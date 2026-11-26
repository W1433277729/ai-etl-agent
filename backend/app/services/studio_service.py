"""Pipeline Studio 业务编排服务：对话、SSE 流式、中断恢复、版本冻结与 Diff。"""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import HTTPException, status
from pydantic import ValidationError
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.observability import bind_observability_context
from app.core.security import UserContext
from app.core.utils import _attr, _enum_value, _http_error
from app.langgraph_agent.graph import GraphConfigurationError
from app.langgraph_agent.nodes.deterministic_gate import (
    DeterministicStaticGate,
    GateSeverity,
    GateValidationResult,
)
from app.langgraph_agent.runner import LangGraphRunner
from app.langgraph_agent.state import EtlGraphState, build_initial_state
from app.models.datasource import DataSource, MetadataProfile
from app.models.enums import (
    ConversationRoleEnum,
    ConversationWorkflowStatusEnum,
    GateStatusEnum,
    PipelineStatusEnum,
)
from app.models.pipeline import (
    ConversationMessage,
    ConversationSession,
    Pipeline,
    PipelineVersion,
)
from app.schemas import studio as st
from app.schemas.etl_plan import EtlPlan, QualityContract, RuntimeSupervisionContract
from app.services.audit_service import audit_service
from app.services.studio_events import StudioEventBus, service_stage_for_node

__all__ = ["ARTIFACT_VERSION_FROZEN", "StudioService", "ensure_pipeline_access"]

logger = logging.getLogger(__name__)
ARTIFACT_VERSION_FROZEN = "ARTIFACT_VERSION_FROZEN"
_GATE_FAILED_STATUS = ConversationWorkflowStatusEnum.GATE_FAILED.value
_MAX_MESSAGE_LENGTH = 4000
_GRAPH_NODE_NAMES = frozenset({
    "intent_recall", "intent_recall_node",
    "intent_parser", "intent_parser_node",
    "plan_generator", "plan_generator_node",
    "deterministic_gate", "deterministic_gate_node",
    "auto_repair", "auto_repair_node",
    "human_review", "human_review_node",
})


@dataclass(slots=True)
class _ChatContext:
    pipeline: Pipeline
    session: ConversationSession
    datasources: dict[str, DataSource]
    state: EtlGraphState


async def ensure_pipeline_access(
    db: AsyncSession,
    pipeline_id: uuid.UUID,
    tenant_id: uuid.UUID,
    project_id: uuid.UUID | None = None,
) -> Pipeline:
    """校验流水线存在且归属当前租户与项目，否则抛出 404。"""
    stmt = select(Pipeline).where(Pipeline.id == pipeline_id, Pipeline.tenant_id == tenant_id)
    pipeline = (await db.execute(stmt)).scalar_one_or_none()
    if pipeline is None:
        raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_NOT_FOUND")
    if project_id is not None and getattr(pipeline, "project_id", None) not in (None, project_id):
        raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_NOT_FOUND")
    return pipeline


def _profile_snapshot(profile: Any) -> dict[str, Any]:
    """把 ``MetadataProfile`` ORM 或字典快照统一转换为状态快照。"""
    raw = _attr(profile, "schema_snapshot", {}) or {}
    snap = raw if isinstance(raw, Mapping) else {}
    cols = _attr(profile, "columns", None)
    pks = _attr(profile, "primary_keys", None)
    pii = _attr(profile, "detected_pii_columns", None) or _attr(profile, "pii_columns", None)
    return {
        "table_name": str(_attr(profile, "table_name", "")),
        "columns": list((cols if cols is not None else snap.get("columns", [])) or []),
        "primary_keys": list((pks if pks is not None else snap.get("primary_keys", [])) or []),
        "detected_pii_columns": list(
            (pii if pii is not None else snap.get("detected_pii_columns", [])) or []
        ),
        "approx_row_count": _attr(profile, "approx_row_count", None),
    }


def _target_profile_snapshot(profiles: Sequence[Any], message: str) -> dict[str, Any]:
    snapshots = [_profile_snapshot(p) for p in profiles]
    if not snapshots:
        raise _http_error(status.HTTP_409_CONFLICT, "TARGET_METADATA_PROFILE_MISSING")
    if len(snapshots) == 1:
        return snapshots[0]
    lowered = message.lower()
    matched = [
        s for s in snapshots
        if str(s["table_name"]).lower() in lowered
        or str(s["table_name"]).rsplit(".", 1)[-1].lower() in lowered
    ]
    if len(matched) == 1:
        return matched[0]
    raise _http_error(status.HTTP_409_CONFLICT, "TARGET_TABLE_AMBIGUOUS")


@dataclass(slots=True)
class StudioService:
    """Studio 业务编排：直接注入 ``AsyncSession`` 与 ``LangGraphRunner``。"""

    db: AsyncSession
    runner: LangGraphRunner
    event_bus: StudioEventBus | None = None

    async def _scalar(self, statement: Any) -> Any:
        return (await self.db.execute(statement)).scalar_one_or_none()

    async def _scalars(self, statement: Any) -> list[Any]:
        return list((await self.db.execute(statement)).scalars().all())

    # --------------------------------------------------------------- pipeline
    async def create_pipeline(
        self, user: UserContext, payload: st.PipelineCreateRequest
    ) -> st.CreatePipelineResponse:
        source = await self._get_datasource(payload.source_datasource_id, user.tenant_id)
        target = await self._get_datasource(payload.target_datasource_id, user.tenant_id)
        if source is None or target is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "DATASOURCE_NOT_FOUND")
        src_proj = getattr(source, "project_id", None)
        tgt_proj = getattr(target, "project_id", None)
        if user.project_id is not None and (
            src_proj not in (None, user.project_id) or tgt_proj not in (None, user.project_id)
        ):
            raise _http_error(status.HTTP_404_NOT_FOUND, "DATASOURCE_NOT_FOUND")
        if src_proj is not None and tgt_proj is not None and src_proj != tgt_proj:
            raise _http_error(status.HTTP_409_CONFLICT, "DATASOURCE_PROJECT_MISMATCH")

        now = datetime.now(UTC)
        pipeline = Pipeline(
            id=uuid.uuid4(),
            tenant_id=user.tenant_id,
            project_id=user.project_id,
            name=payload.name,
            description=payload.description,
            source_ds_id=payload.source_datasource_id,
            target_ds_id=payload.target_datasource_id,
            current_version_id=None,
            created_by=user.user_id,
            status=PipelineStatusEnum.DRAFT,
            created_at=now,
            updated_at=now,
        )
        self.db.add(pipeline)
        await self.db.flush()
        session = await self._create_session(user.tenant_id, pipeline.id, user.user_id)
        await self.db.commit()
        return st.CreatePipelineResponse(
            pipeline=st.StudioPipelineResponse.model_validate(pipeline),
            session=_session_response(session),
        )

    async def list_pipelines(self, user: UserContext) -> st.PipelineListResponse:
        stmt = select(Pipeline).where(Pipeline.tenant_id == user.tenant_id)
        if user.project_id is not None:
            stmt = stmt.where(
                (Pipeline.project_id == user.project_id) | (Pipeline.project_id.is_(None))
            )
        pipelines = await self._scalars(stmt.order_by(Pipeline.updated_at.desc()).limit(200))
        if not pipelines:
            return st.PipelineListResponse(items=[], total=0)

        pids = [p.id for p in pipelines]
        count_rows = (
            await self.db.execute(
                select(PipelineVersion.pipeline_id, func.count())
                .where(PipelineVersion.pipeline_id.in_(pids))
                .group_by(PipelineVersion.pipeline_id)
            )
        ).all()
        totals = {pid: int(cnt) for pid, cnt in count_rows}

        cur_ids = [p.current_version_id for p in pipelines if p.current_version_id is not None]
        sha_map: dict[uuid.UUID, str] = {}
        if cur_ids:
            sha_rows = (
                await self.db.execute(
                    select(PipelineVersion.id, PipelineVersion.version_sha256).where(
                        PipelineVersion.id.in_(cur_ids)
                    )
                )
            ).all()
            sha_map = {vid: str(sha) for vid, sha in sha_rows}

        items = [
            st.PipelineListItem(
                **st.StudioPipelineResponse.model_validate(p).model_dump(),
                project_id=getattr(p, "project_id", None),
                current_version_sha256=(
                    sha_map.get(p.current_version_id) if p.current_version_id else None
                ),
                version_total=totals.get(p.id, 0),
            )
            for p in pipelines
        ]
        return st.PipelineListResponse(items=items, total=len(items))

    async def get_pipeline(
        self, pipeline_id: uuid.UUID, user: UserContext
    ) -> st.StudioPipelineResponse:
        pipeline = await ensure_pipeline_access(
            self.db, pipeline_id, user.tenant_id, user.project_id
        )
        return st.StudioPipelineResponse.model_validate(pipeline)

    # ------------------------------------------------------------------- chat
    async def chat(
        self, pipeline_id: uuid.UUID, payload: st.ChatRequest, user: UserContext
    ) -> st.ChatResponse:
        with bind_observability_context(tenant_id=str(user.tenant_id)):
            context = await self._prepare_chat(pipeline_id, payload, user)
            result = await self._run_graph(
                self.runner.start,
                thread_id=str(context.session.langgraph_thread_id),
                state=context.state,
                datasources=context.datasources,
            )
            response = _chat_response(context.pipeline, context.session, result)
            await self._persist_chat(context, payload, response)
            return response

    async def _prepare_chat(
        self, pipeline_id: uuid.UUID, payload: st.ChatRequest, user: UserContext
    ) -> _ChatContext:
        pipeline = await ensure_pipeline_access(
            self.db, pipeline_id, user.tenant_id, user.project_id
        )
        session = await self._get_latest_session(pipeline_id)
        if session is None:
            session = await self._create_session(user.tenant_id, pipeline_id, user.user_id)
        source_snaps, target_snap = await self._load_profiles(pipeline, payload.message)
        datasources = await self._load_datasources(pipeline, user.tenant_id)
        state = build_initial_state(
            thread_id=str(session.langgraph_thread_id),
            pipeline_id=str(pipeline_id),
            tenant_id=str(user.tenant_id),
            maker_id=str(user.user_id),
            user_request=payload.message,
            source_datasource_id=str(pipeline.source_ds_id),
            target_datasource_id=str(pipeline.target_ds_id),
            source_profile_snapshot=source_snaps,
            target_profile_snapshot=target_snap,
            source_tables=[s["table_name"] for s in source_snaps],
        )
        return _ChatContext(
            pipeline=pipeline, session=session, datasources=datasources, state=state
        )

    async def _persist_chat(
        self, context: _ChatContext, payload: st.ChatRequest, response: st.ChatResponse
    ) -> None:
        await self._add_message(
            context.session.id, ConversationRoleEnum.USER.value, payload.message, None
        )
        await self._persist_session(context.session, response)
        await self.db.commit()

    # ------------------------------------------------------------- chat stream
    async def stream_chat(
        self, pipeline_id: uuid.UUID, payload: st.ChatRequest, user: UserContext
    ) -> AsyncIterator[dict[str, Any]]:
        """运行 LangGraph 并逐事件产出 SSE 事件（不包含任何凭据/原始样本）。"""
        pkey = str(pipeline_id)
        with bind_observability_context(tenant_id=str(user.tenant_id)):
            try:
                context = await self._prepare_chat(pipeline_id, payload, user)
            except HTTPException as exc:
                yield await self._emit_failure(pkey, str(exc.detail), exc.status_code)
                return
            except Exception as exc:  # noqa: BLE001 —— 只暴露稳定错误码
                logger.error("studio_stream_prepare_failed type=%s", type(exc).__name__)
                yield await self._emit_failure(pkey, "GRAPH_EXECUTION_FAILED")
                return

            tid = str(context.session.langgraph_thread_id)
            try:
                for item in ("started", "completed"):
                    yield await self._emit(
                        pkey,
                        f"node.{item}",
                        node="prepare",
                        status=item,
                        payload={"stage": "profile"},
                    )
                streamer = getattr(self.runner, "astream_events", None)
                if callable(streamer):
                    stream = streamer(
                        thread_id=tid, state=context.state, datasources=context.datasources
                    )
                    async for event in self._stream_graph_events(pkey, stream):
                        yield event
                    result = await self._run_graph(self.runner.load_state, thread_id=tid)
                else:  # pragma: no cover - 兼容测试注入的简化运行器
                    result = await self._run_graph(
                        self.runner.start,
                        thread_id=tid,
                        state=context.state,
                        datasources=context.datasources,
                    )
                response = _chat_response(context.pipeline, context.session, result)
                await self._persist_chat(context, payload, response)
                async for event in self._emit_completion_events(pkey, response):
                    yield event
            except HTTPException as exc:
                await self._safe_rollback()
                yield await self._emit_failure(pkey, str(exc.detail), exc.status_code)
            except Exception as exc:  # noqa: BLE001
                logger.error("studio_stream_failed type=%s", type(exc).__name__)
                await self._safe_rollback()
                yield await self._emit_failure(pkey, "GRAPH_EXECUTION_FAILED")

    async def _emit_completion_events(
        self, pkey: str, response: st.ChatResponse
    ) -> AsyncIterator[dict[str, Any]]:
        if response.clarification_request is not None:
            yield await self._emit(
                pkey, "clarification", status="interrupted",
                payload=response.clarification_request.model_dump(mode="json"),
            )
        if response.candidate_etl_plan is not None or response.candidate_hocon:
            yield await self._emit(
                pkey, "artifact.ready", status=response.status.lower(),
                payload={
                    "candidate_etl_plan": response.candidate_etl_plan,
                    "candidate_hocon": response.candidate_hocon,
                    "dag": response.dag.model_dump(mode="json") if response.dag else None,
                    "gate_report": (
                        response.gate_report.model_dump(mode="json")
                        if response.gate_report else None
                    ),
                },
            )
        yield await self._emit(
            pkey, "run.completed", status=response.status, payload=response.model_dump(mode="json")
        )

    async def _emit_failure(
        self, pkey: str, error_code: str, http_status: int | None = None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"error_code": error_code}
        if http_status is not None:
            payload["http_status"] = http_status
        return await self._emit(pkey, "run.failed", status="failed", payload=payload)

    async def _stream_graph_events(
        self, pkey: str, source: AsyncIterator[Mapping[str, Any]]
    ) -> AsyncIterator[dict[str, Any]]:
        """把 LangGraph 原生事件流投影为 Studio 领域事件。"""
        async for raw in source:
            ev = str(raw.get("event") or "")
            node = str(raw.get("name") or "")
            if node not in _GRAPH_NODE_NAMES:
                continue
            stage = service_stage_for_node(node)
            if ev == "on_chain_start":
                yield await self._emit(
                    pkey, "node.started", node=node, status="started", payload={"stage": stage}
                )
            elif ev == "on_chain_end":
                yield await self._emit(
                    pkey, "node.completed", node=node, status="completed", payload={"stage": stage}
                )
                if stage == "gate":
                    gate_evt = _gate_event_from_node_output(raw)
                    if gate_evt is not None:
                        yield await self._emit(
                            pkey, "gate.completed", node=node,
                            status="passed" if gate_evt["passed"] else "failed",
                            payload=gate_evt,
                        )

    async def _emit(
        self, pipeline_id: str, event_type: str, *,
        node: str | None = None, status: str = "", payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self.event_bus is None:
            return {
                "event_id": "", "type": event_type, "node": node or "", "status": status,
                "payload": dict(payload or {}), "timestamp": datetime.now(UTC).isoformat(),
            }
        return await self.event_bus.publish(
            pipeline_id, event_type, node=node, status=status, payload=payload
        )

    async def _safe_rollback(self) -> None:
        try:
            await self.db.rollback()
        except Exception as exc:  # noqa: BLE001
            logger.warning("studio_stream_rollback_failed type=%s", type(exc).__name__)

    # ----------------------------------------------------------------- resume
    async def resume(
        self, pipeline_id: uuid.UUID, payload: st.ResumeRequest, user: UserContext
    ) -> st.ChatResponse:
        with bind_observability_context(tenant_id=str(user.tenant_id)):
            pipeline = await ensure_pipeline_access(
                self.db, pipeline_id, user.tenant_id, user.project_id
            )
            session = await self._get_latest_session(pipeline_id)
            if session is None:
                raise _http_error(status.HTTP_404_NOT_FOUND, "CONVERSATION_SESSION_NOT_FOUND")
            datasources = await self._load_datasources(pipeline, user.tenant_id)
            resume_value: dict[str, Any] = (
                {"action": payload.action, "fixes": dict(payload.answers)}
                if payload.action is not None
                else {"answers": dict(payload.answers)}
            )
            result = await self._run_graph(
                self.runner.resume,
                thread_id=str(session.langgraph_thread_id),
                resume_value=resume_value,
                datasources=datasources,
            )
            response = _chat_response(pipeline, session, result)
            await self._add_message(
                session.id,
                ConversationRoleEnum.USER.value,
                f"resume action={payload.action or 'ANSWERS'}",
                dict(payload.answers) or None,
            )
            await self._persist_session(session, response)
            await self.db.commit()
            return response

    # ----------------------------------------------------------------- freeze
    async def freeze_version(
        self, pipeline_id: uuid.UUID, payload: st.FreezeVersionRequest, user: UserContext
    ) -> st.FreezeVersionResponse:
        pipeline = await ensure_pipeline_access(
            self.db, pipeline_id, user.tenant_id, user.project_id
        )
        session = await self._resolve_freeze_session(
            pipeline_id, payload.session_id, user.tenant_id
        )
        state = await self._run_graph(
            self.runner.load_state, thread_id=str(session.langgraph_thread_id)
        )
        if not state.get("gate_passed"):
            raise _http_error(status.HTTP_409_CONFLICT, "GATE_NOT_PASSED")

        plan, quality, supervision, hocon = _candidate_artifacts(state)
        revalidation, schema_mapping, version_sha256 = self._revalidate_freeze_artifacts(
            pipeline=pipeline, state=state, plan=plan,
            quality=quality, supervision=supervision, hocon=hocon,
        )
        existing = await self._scalar(
            select(PipelineVersion).where(PipelineVersion.version_sha256 == version_sha256)
        )
        if existing is not None:
            return _existing_freeze_response(existing, pipeline, version_sha256)

        return await self._persist_frozen_version(
            pipeline=pipeline, user=user, plan=plan, quality=quality,
            supervision=supervision, hocon=hocon, schema_mapping=schema_mapping,
            revalidation=revalidation, version_sha256=version_sha256,
        )

    async def _resolve_freeze_session(
        self, pipeline_id: uuid.UUID, session_id: uuid.UUID | None, tenant_id: uuid.UUID
    ) -> ConversationSession:
        if session_id is not None:
            session = await self._scalar(
                select(ConversationSession).where(
                    ConversationSession.id == session_id,
                    ConversationSession.tenant_id == tenant_id,
                )
            )
        else:
            session = await self._get_latest_session(pipeline_id)
        if session is None or session.pipeline_id != pipeline_id:
            raise _http_error(status.HTTP_404_NOT_FOUND, "CONVERSATION_SESSION_NOT_FOUND")
        return session

    def _revalidate_freeze_artifacts(
        self, *, pipeline: Pipeline, state: Mapping[str, Any], plan: EtlPlan,
        quality: QualityContract, supervision: RuntimeSupervisionContract, hocon: str,
    ) -> tuple[GateValidationResult, dict[str, Any], str]:
        src_snaps = [
            s for s in (state.get("source_profile_snapshot") or []) if isinstance(s, Mapping)
        ]
        raw_tgt = state.get("target_profile_snapshot")
        tgt_snap = raw_tgt if isinstance(raw_tgt, Mapping) else None
        revalidation = DeterministicStaticGate.validate(
            plan, hocon, src_snaps, tgt_snap, quality, intent_text=state.get("user_request")
        )
        if not revalidation.passed:
            raise _http_error(status.HTTP_409_CONFLICT, "GATE_REVALIDATION_FAILED")

        schema_mapping = st.build_schema_mapping_snapshot(plan, src_snaps, tgt_snap)
        version_sha256 = st.compute_pipeline_version_sha256(
            plan=plan, quality=quality, supervision=supervision, hocon_text=hocon,
            schema_mapping=schema_mapping, source_datasource_id=pipeline.source_ds_id,
            target_datasource_id=pipeline.target_ds_id,
        )
        return revalidation, schema_mapping, version_sha256

    async def _persist_frozen_version(
        self, *, pipeline: Pipeline, user: UserContext, plan: EtlPlan,
        quality: QualityContract, supervision: RuntimeSupervisionContract, hocon: str,
        schema_mapping: dict[str, Any], revalidation: GateValidationResult, version_sha256: str,
    ) -> st.FreezeVersionResponse:
        locked = await self._scalar(
            select(Pipeline)
            .where(Pipeline.id == pipeline.id, Pipeline.tenant_id == user.tenant_id)
            .with_for_update()
        )
        if locked is None:
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_NOT_FOUND")

        max_no = (
            await self.db.execute(
                select(func.coalesce(func.max(PipelineVersion.version_no), 0)).where(
                    PipelineVersion.pipeline_id == pipeline.id
                )
            )
        ).scalar_one()
        version_no = int(max_no) + 1
        version_id = uuid.uuid4()
        now = datetime.now(UTC)

        version = PipelineVersion(
            id=version_id, pipeline_id=pipeline.id, version_no=version_no,
            version_sha256=version_sha256, etl_plan_json=plan.model_dump(mode="json"),
            hocon_content=hocon, quality_contract_json=quality.model_dump(mode="json"),
            supervision_contract_json=supervision.model_dump(mode="json"),
            schema_mapping_json=schema_mapping, gate_status=GateStatusEnum.PASSED,
            gate_report_json=revalidation.model_dump(mode="json"),
            created_by=user.user_id, created_at=now,
        )
        ledger_payload = {
            "pipeline_id": str(pipeline.id), "pipeline_version_id": str(version_id),
            "version_no": version_no, "version_sha256": version_sha256,
            "gate_status": GateStatusEnum.PASSED.value,
            "gate_ast_digest": revalidation.ast_digest,
            "source_datasource_id": str(pipeline.source_ds_id),
            "target_datasource_id": str(pipeline.target_ds_id), "created_by": str(user.user_id),
        }
        try:
            self.db.add(version)
            await self.db.flush()
            await audit_service.record(
                self.db, tenant_id=user.tenant_id, actor_id=user.user_id,
                action=ARTIFACT_VERSION_FROZEN, resource_type="pipeline_version",
                resource_id=version_id, artifact_hash=version_sha256, details_json=ledger_payload,
            )
            await self.db.execute(
                update(Pipeline).where(Pipeline.id == pipeline.id).values(
                    current_version_id=version_id,
                    status=PipelineStatusEnum.VERSION_FROZEN,
                    updated_at=now,
                )
            )
            await self.db.commit()
        except IntegrityError:
            await self.db.rollback()
            existing = await self._scalar(
                select(PipelineVersion).where(PipelineVersion.version_sha256 == version_sha256)
            )
            if existing is not None:
                return _existing_freeze_response(existing, pipeline, version_sha256)
            raise _http_error(status.HTTP_409_CONFLICT, "VERSION_FREEZE_CONFLICT") from None
        except Exception:
            await self.db.rollback()
            raise

        return st.FreezeVersionResponse(
            pipeline_version_id=version_id, version_no=version_no, version_sha256=version_sha256,
            gate_status="PASSED", ledger_seq_no=version_no, ledger_hash=version_sha256,
        )

    # ------------------------------------------------------------------ query
    async def list_versions(
        self, pipeline_id: uuid.UUID, user: UserContext
    ) -> st.PipelineVersionListResponse:
        await ensure_pipeline_access(self.db, pipeline_id, user.tenant_id, user.project_id)
        versions = await self._scalars(
            select(PipelineVersion)
            .where(PipelineVersion.pipeline_id == pipeline_id)
            .order_by(PipelineVersion.version_no.desc())
        )
        items = [_version_summary(v) for v in versions]
        return st.PipelineVersionListResponse(items=items, total=len(items))

    async def get_version(
        self, pipeline_id: uuid.UUID, version_id: uuid.UUID, user: UserContext
    ) -> st.PipelineVersionDetailResponse:
        await ensure_pipeline_access(self.db, pipeline_id, user.tenant_id, user.project_id)
        version = await self._scalar(
            select(PipelineVersion).where(PipelineVersion.id == version_id)
        )
        if version is None or version.pipeline_id != pipeline_id:
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")
        return st.PipelineVersionDetailResponse(
            **_version_summary(version).model_dump(),
            etl_plan=dict(version.etl_plan_json or {}),
            hocon_content=str(version.hocon_content or ""),
            quality_contract=dict(version.quality_contract_json or {}),
            supervision_contract=dict(version.supervision_contract_json or {}),
            schema_mapping=dict(version.schema_mapping_json or {}),
            gate_report=dict(version.gate_report_json or {}),
        )

    async def diff_versions(
        self, pipeline_id: uuid.UUID, v1: uuid.UUID, v2: uuid.UUID, user: UserContext
    ) -> st.VersionDiffResponse:
        await ensure_pipeline_access(self.db, pipeline_id, user.tenant_id, user.project_id)
        before = await self._scalar(select(PipelineVersion).where(PipelineVersion.id == v1))
        after = await self._scalar(select(PipelineVersion).where(PipelineVersion.id == v2))
        if (
            before is None or after is None
            or before.pipeline_id != pipeline_id or after.pipeline_id != pipeline_id
        ):
            raise _http_error(status.HTTP_404_NOT_FOUND, "PIPELINE_VERSION_NOT_FOUND")
        hocon_diff = st.diff_hocon(str(before.hocon_content or ""), str(after.hocon_content or ""))
        return st.VersionDiffResponse(
            pipeline_id=pipeline_id,
            v1=_version_summary(before),
            v2=_version_summary(after),
            schema_mapping=st.diff_schema_mappings(
                dict(before.schema_mapping_json or {}), dict(after.schema_mapping_json or {})
            ),
            quality_rules=st.diff_quality_contracts(
                dict(before.quality_contract_json or {}), dict(after.quality_contract_json or {})
            ),
            hocon_diff=hocon_diff,
            hocon_identical=not hocon_diff,
        )

    # ---------------------------------------------------------------- internal
    async def _get_datasource(
        self, datasource_id: uuid.UUID, tenant_id: uuid.UUID
    ) -> DataSource | None:
        return await self._scalar(
            select(DataSource).where(
                DataSource.id == datasource_id, DataSource.tenant_id == tenant_id
            )
        )

    async def _create_session(
        self, tenant_id: uuid.UUID, pipeline_id: uuid.UUID, maker_id: uuid.UUID
    ) -> ConversationSession:
        now = datetime.now(UTC)
        session = ConversationSession(
            id=uuid.uuid4(), tenant_id=tenant_id, pipeline_id=pipeline_id,
            langgraph_thread_id=str(uuid.uuid4()), maker_id=maker_id,
            workflow_status=ConversationWorkflowStatusEnum.RUNNING,
            pending_clarification=None, created_at=now, updated_at=now,
        )
        self.db.add(session)
        await self.db.flush()
        return session

    async def _get_latest_session(self, pipeline_id: uuid.UUID) -> ConversationSession | None:
        return await self._scalar(
            select(ConversationSession)
            .where(ConversationSession.pipeline_id == pipeline_id)
            .order_by(ConversationSession.updated_at.desc())
            .limit(1)
        )

    async def _add_message(
        self, session_id: uuid.UUID, role: str, content: str,
        structured_payload: Mapping[str, Any] | None,
    ) -> None:
        self.db.add(
            ConversationMessage(
                id=uuid.uuid4(), session_id=session_id, role=ConversationRoleEnum(role),
                content=content[:_MAX_MESSAGE_LENGTH],
                structured_payload=dict(structured_payload) if structured_payload else None,
                created_at=datetime.now(UTC),
            )
        )
        await self.db.flush()

    async def _load_profiles(
        self, pipeline: Pipeline, message: str
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        src = await self._scalars(
            select(MetadataProfile)
            .where(MetadataProfile.datasource_id == pipeline.source_ds_id)
            .order_by(MetadataProfile.table_name.asc())
        )
        tgt = await self._scalars(
            select(MetadataProfile)
            .where(MetadataProfile.datasource_id == pipeline.target_ds_id)
            .order_by(MetadataProfile.table_name.asc())
        )
        if not src:
            raise _http_error(status.HTTP_409_CONFLICT, "SOURCE_METADATA_PROFILE_MISSING")
        return [_profile_snapshot(p) for p in src], _target_profile_snapshot(tgt, message)

    async def _load_datasources(
        self, pipeline: Pipeline, tenant_id: uuid.UUID
    ) -> dict[str, DataSource]:
        source = await self._get_datasource(pipeline.source_ds_id, tenant_id)
        target = await self._get_datasource(pipeline.target_ds_id, tenant_id)
        if source is None or target is None:
            raise _http_error(status.HTTP_409_CONFLICT, "DATASOURCE_NOT_FOUND")
        return {str(source.id): source, str(target.id): target}

    async def _run_graph(self, method: Any, **kwargs: Any) -> Mapping[str, Any]:
        try:
            return await method(**kwargs)
        except GraphConfigurationError as exc:
            raise _http_error(status.HTTP_503_SERVICE_UNAVAILABLE, exc.code) from exc
        except Exception as exc:  # noqa: BLE001 —— 只向客户端暴露稳定错误码
            logger.error("studio_graph_failure type=%s", type(exc).__name__)
            raise _http_error(status.HTTP_502_BAD_GATEWAY, "GRAPH_EXECUTION_FAILED") from exc

    async def _persist_session(
        self, session: ConversationSession, response: st.ChatResponse
    ) -> None:
        pending = (
            response.clarification_request.model_dump(mode="json")
            if response.clarification_request else None
        )
        wf_status = (
            ConversationWorkflowStatusEnum.INTERRUPTED_CLARIFICATION.value
            if response.status == "INTERRUPTED_CLARIFICATION" else response.workflow_status
        )
        await self.db.execute(
            update(ConversationSession).where(ConversationSession.id == session.id).values(
                workflow_status=ConversationWorkflowStatusEnum(wf_status),
                pending_clarification=pending,
                updated_at=datetime.now(UTC),
            )
        )
        await self._add_message(
            session.id, ConversationRoleEnum.ASSISTANT.value,
            f"studio status={response.status}", response.model_dump(mode="json"),
        )


# ---------------------------------------------------------------------------
# 响应构造辅助
# ---------------------------------------------------------------------------
def _can_auto_repair(errors: Sequence[Mapping[str, Any]]) -> bool:
    if not errors:
        return False
    p0 = any(str(i.get("severity") or "") == GateSeverity.P0_BLOCKED.value for i in errors)
    return not p0 and all(bool(i.get("repairable")) for i in errors)


def _existing_freeze_response(
    version: PipelineVersion, pipeline: Pipeline, version_sha256: str
) -> st.FreezeVersionResponse:
    if version.pipeline_id != pipeline.id:
        raise _http_error(status.HTTP_409_CONFLICT, "VERSION_HASH_CONFLICT")
    return st.FreezeVersionResponse(
        pipeline_version_id=version.id, version_no=int(version.version_no),
        version_sha256=version_sha256, gate_status="PASSED",
        ledger_seq_no=int(version.version_no), ledger_hash=version_sha256,
    )


def _session_response(session: Any) -> st.ConversationSessionResponse:
    created_at = _attr(session, "created_at") or datetime.now(UTC)
    wf = _attr(session, "workflow_status", ConversationWorkflowStatusEnum.RUNNING.value)
    return st.ConversationSessionResponse(
        id=uuid.UUID(str(_attr(session, "id"))),
        pipeline_id=uuid.UUID(str(_attr(session, "pipeline_id"))),
        langgraph_thread_id=str(_attr(session, "langgraph_thread_id")),
        maker_id=uuid.UUID(str(_attr(session, "maker_id"))),
        workflow_status=_enum_value(wf),
        pending_clarification=_attr(session, "pending_clarification"),
        created_at=created_at, updated_at=_attr(session, "updated_at") or created_at,
    )


def _version_summary(version: Any) -> st.PipelineVersionSummary:
    return st.PipelineVersionSummary(
        id=uuid.UUID(str(_attr(version, "id"))),
        pipeline_id=uuid.UUID(str(_attr(version, "pipeline_id"))),
        version_no=int(_attr(version, "version_no")),
        version_sha256=str(_attr(version, "version_sha256")),
        gate_status=_enum_value(_attr(version, "gate_status")),
        created_by=uuid.UUID(str(_attr(version, "created_by"))),
        created_at=_attr(version, "created_at") or datetime.now(UTC),
    )


def _candidate_artifacts(
    state: Mapping[str, Any],
) -> tuple[EtlPlan, QualityContract, RuntimeSupervisionContract, str]:
    plan_raw = state.get("candidate_etl_plan")
    quality_raw = state.get("candidate_quality_contract")
    sup_raw = state.get("candidate_supervision_contract")
    hocon = state.get("candidate_hocon")
    if not isinstance(plan_raw, Mapping) or not isinstance(quality_raw, Mapping):
        raise _http_error(status.HTTP_409_CONFLICT, "CANDIDATE_ARTIFACT_MISSING")
    if not isinstance(sup_raw, Mapping):
        raise _http_error(status.HTTP_409_CONFLICT, "CANDIDATE_SUPERVISION_MISSING")
    if not isinstance(hocon, str) or not hocon.strip():
        raise _http_error(status.HTTP_409_CONFLICT, "CANDIDATE_HOCON_MISSING")
    try:
        return (
            EtlPlan.model_validate(plan_raw), QualityContract.model_validate(quality_raw),
            RuntimeSupervisionContract.model_validate(sup_raw), hocon,
        )
    except ValidationError as exc:
        raise _http_error(status.HTTP_409_CONFLICT, "CANDIDATE_ARTIFACT_INVALID") from exc


def _clarification_view(payload: Mapping[str, Any]) -> st.ClarificationRequestView:
    raw_errors = payload.get("gate_errors") or []
    try:
        return st.ClarificationRequestView(
            request_id=str(payload.get("request_id") or "clarify"),
            reason=str(payload.get("reason") or "MISSING_SLOTS"),
            questions=list(payload.get("questions") or []),
            gate_errors=[st.GateIssueView(**i) for i in raw_errors if isinstance(i, Mapping)],
        )
    except ValidationError as exc:
        raise _http_error(status.HTTP_502_BAD_GATEWAY, "CLARIFICATION_PAYLOAD_INVALID") from exc


def _gate_event_from_node_output(raw: Mapping[str, Any]) -> dict[str, Any] | None:
    """从 ``deterministic_gate`` 节点输出中提取可安全广播的门禁摘要。"""
    data = raw.get("data")
    output = data.get("output") if isinstance(data, Mapping) else None
    if not isinstance(output, Mapping):
        return None
    errors = [i for i in output.get("gate_validation_errors") or [] if isinstance(i, Mapping)]
    warnings = [i for i in output.get("gate_validation_warnings") or [] if isinstance(i, Mapping)]
    return {
        "passed": bool(output.get("gate_passed")),
        "error_codes": [str(i.get("code") or "") for i in errors],
        "warning_codes": [str(i.get("code") or "") for i in warnings],
        "ast_digest": str(output.get("gate_ast_digest") or ""),
        "can_auto_repair": _can_auto_repair(errors),
    }


def _gate_report(state: Mapping[str, Any]) -> st.GateReportView | None:
    digest = state.get("gate_ast_digest")
    if not isinstance(digest, str) or not digest:
        return None
    raw_errors = [i for i in state.get("gate_validation_errors") or [] if isinstance(i, Mapping)]
    raw_warns = [i for i in state.get("gate_validation_warnings") or [] if isinstance(i, Mapping)]
    return st.GateReportView(
        passed=bool(state.get("gate_passed")),
        errors=[st.GateIssueView(**i) for i in raw_errors],
        warnings=[st.GateIssueView(**i) for i in raw_warns],
        ast_digest=digest, can_auto_repair=_can_auto_repair(raw_errors),
    )


def _chat_response(pipeline: Any, session: Any, state: Mapping[str, Any]) -> st.ChatResponse:
    interrupts = list(state.get("__interrupt__") or [])
    clarification: st.ClarificationRequestView | None = None
    if interrupts:
        payload = getattr(interrupts[0], "value", None)
        if isinstance(payload, Mapping):
            clarification = _clarification_view(payload)
        response_status = "INTERRUPTED_CLARIFICATION"
    elif state.get("gate_passed"):
        response_status = "COMPLETED"
    elif _enum_value(state.get("workflow_status")) == _GATE_FAILED_STATUS:
        response_status = "GATE_FAILED"
    else:
        response_status = "RUNNING"

    plan_payload = state.get("candidate_etl_plan")
    plan = None
    if isinstance(plan_payload, Mapping):
        try:
            plan = EtlPlan.model_validate(plan_payload)
        except ValidationError:
            plan = None
    hocon = state.get("candidate_hocon")
    fallback = state.get("generation_fallback_note")
    wf_status = state.get("workflow_status", ConversationWorkflowStatusEnum.RUNNING.value)
    trace = [dict(e) for e in (state.get("specialist_trace") or []) if isinstance(e, Mapping)]
    return st.ChatResponse(
        status=response_status,  # type: ignore[arg-type]
        pipeline_id=uuid.UUID(str(_attr(pipeline, "id"))),
        session_id=uuid.UUID(str(_attr(session, "id"))),
        thread_id=str(_attr(session, "langgraph_thread_id")),
        workflow_status=_enum_value(wf_status),
        generation_provider=str(state.get("generation_provider") or "DETERMINISTIC"),
        generation_fallback_note=str(fallback) if isinstance(fallback, str) and fallback else None,
        clarification_request=clarification,
        candidate_etl_plan=plan.model_dump(mode="json") if plan is not None else None,
        candidate_hocon=hocon if isinstance(hocon, str) else None,
        dag=st.build_dag(plan) if plan is not None else None,
        gate_report=_gate_report(state) if plan is not None else None,
        specialist_trace=trace,
    )
