"""Phase 7：Studio 节点 SSE 流式推送（离线单元测试，不依赖 Redis/Docker）。"""

from __future__ import annotations

import json
import uuid
from typing import Any

from app.api.v1.studio import StudioService
from app.core.crypto_canonical import Ed25519KeyManager
from app.core.security import UserContext
from app.models.enums import RoleEnum
from app.schemas.studio import ChatRequest
from app.services.studio_events import (
    InMemoryStudioEventBus,
    format_sse_event,
    sanitize_event_payload,
    service_stage_for_node,
)
from test_phase3_langgraph_gate import (
    COMPLETE_REQUEST,
    LANDING_REQUEST,
    _InMemoryStudioRunner,
    _InMemoryStudioStore,
    _landing_source_profiles,
    _profile_record,
    _source_datasource,
    _target_datasource,
    _target_profile,
)


def _build_service() -> tuple[StudioService, UserContext, Any]:
    tenant_id = uuid.uuid4()
    maker = UserContext(
        user_id=uuid.uuid4(),
        tenant_id=tenant_id,
        username="maker_alice",
        roles={RoleEnum.MAKER},
    )
    source = _source_datasource()
    target = _target_datasource()
    source.tenant_id = tenant_id
    target.tenant_id = tenant_id
    store = _InMemoryStudioStore(
        source_datasource=source,
        target_datasource=target,
        source_profiles=[_profile_record(item) for item in _landing_source_profiles()],
        target_profiles=[_profile_record(_target_profile())],
    )
    service = StudioService(
        store=store,
        runner=_InMemoryStudioRunner(),
        key_manager=Ed25519KeyManager(key_id="studio-stream-test"),
        event_bus=InMemoryStudioEventBus(),
    )
    return service, maker, store


async def _create_pipeline(service: StudioService, maker: UserContext) -> uuid.UUID:
    from app.schemas.studio import PipelineCreateRequest

    response = await service.create_pipeline(
        maker,
        PipelineCreateRequest(
            name="SSE 流式推送验证",
            description="orders + users 宽表",
            source_datasource_id=next(iter(service.store.datasources)),
            target_datasource_id=list(service.store.datasources)[1],
        ),
    )
    return response.pipeline.id


async def _collect_events(
    service: StudioService,
    maker: UserContext,
    pipeline_id: uuid.UUID,
    message: str,
):
    return [
        event
        async for event in service.stream_chat(pipeline_id, ChatRequest(message=message), maker)
    ]


# ---------------------------------------------------------------------------
# 脱敏与编码
# ---------------------------------------------------------------------------
def test_sanitize_event_payload_drops_credentials_and_redacts_plaintext() -> None:
    payload = {
        "candidate_hocon": (
            "jdbc { password = \"Hunter2\" }\n"
            "source { password = \"${SECRET_SOURCE_PASSWORD}\" }"
        ),
        "raw_secret": "Hunter2",
        "nested": {"api_key": "sk-123", "note": "Bearer abcdefghijklmnop"},
        "safe": "orders",
    }
    sanitized = sanitize_event_payload(payload)
    rendered = json.dumps(sanitized)
    assert "raw_secret" not in sanitized
    assert "api_key" not in sanitized["nested"]
    assert "Hunter2" not in rendered
    assert "${SECRET_SOURCE_PASSWORD}" in sanitized["candidate_hocon"]
    assert "Bearer abcdefghijklmnop" not in sanitized["nested"]["note"]
    assert sanitized["safe"] == "orders"


def test_stage_mapping_and_sse_frame() -> None:
    assert service_stage_for_node("intent_parser") == "intent"
    assert service_stage_for_node("plan_generator") == "generate"
    assert service_stage_for_node("deterministic_gate") == "gate"
    assert service_stage_for_node("auto_repair") == "repair"
    frame = format_sse_event(
        {
            "event_id": "1-0",
            "type": "node.started",
            "node": "intent_parser",
            "status": "started",
            "payload": {"stage": "intent"},
            "timestamp": "2026-01-01T00:00:00Z",
        }
    )
    assert frame.startswith("id: 1-0\n")
    assert "event: node.started\n" in frame
    data_line = next(line for line in frame.splitlines() if line.startswith("data: "))
    assert json.loads(data_line[len("data: ") :])["payload"]["stage"] == "intent"


# ---------------------------------------------------------------------------
# 事件总线回放
# ---------------------------------------------------------------------------
async def test_in_memory_event_bus_replays_from_last_event_id() -> None:
    bus = InMemoryStudioEventBus()
    pipeline_id = uuid.uuid4()
    first = await bus.publish(pipeline_id, "node.started", node="prepare", status="started")
    second = await bus.publish(
        pipeline_id,
        "run.completed",
        status="COMPLETED",
        payload={"ok": True},
    )
    replay = await bus.read(pipeline_id, first["event_id"])
    assert [event["event_id"] for event in replay] == [second["event_id"]]
    all_events = await bus.read(pipeline_id)
    assert [event["event_id"] for event in all_events] == [
        first["event_id"],
        second["event_id"],
    ]


# ---------------------------------------------------------------------------
# StudioService.stream_chat
# ---------------------------------------------------------------------------
async def test_stream_chat_emits_node_events_and_matches_sync_result() -> None:
    service, maker, _store = _build_service()
    pipeline_id = await _create_pipeline(service, maker)
    events = await _collect_events(service, maker, pipeline_id, COMPLETE_REQUEST)

    types = [event["type"] for event in events]
    assert "node.started" in types
    assert "node.completed" in types
    assert "gate.completed" in types
    assert "artifact.ready" in types
    assert types[-1] == "run.completed"

    started_nodes = {event["node"] for event in events if event["type"] == "node.started"}
    completed_nodes = {event["node"] for event in events if event["type"] == "node.completed"}
    assert {"prepare", "intent_parser", "plan_generator", "deterministic_gate"} <= started_nodes
    assert {"intent_parser", "plan_generator", "deterministic_gate"} <= completed_nodes

    gate_events = [event for event in events if event["type"] == "gate.completed"]
    assert gate_events
    assert gate_events[0]["payload"]["can_auto_repair"] is True
    assert gate_events[-1]["payload"]["passed"] is True
    assert gate_events[-1]["payload"]["ast_digest"]

    artifact_event = next(event for event in events if event["type"] == "artifact.ready")
    assert artifact_event["payload"]["candidate_etl_plan"]["target_table"]
    assert "${SECRET_" in artifact_event["payload"]["candidate_hocon"]

    final = events[-1]["payload"]
    assert final["status"] == "COMPLETED"
    assert final["gate_report"]["passed"] is True
    assert final["candidate_hocon"]
    rendered = json.dumps(events, ensure_ascii=False)
    assert "Hunter2" not in rendered
    assert "raw_secret" not in rendered


async def test_stream_chat_emits_clarification_event() -> None:
    service, maker, _store = _build_service()
    pipeline_id = await _create_pipeline(service, maker)
    events = await _collect_events(service, maker, pipeline_id, LANDING_REQUEST)

    types = [event["type"] for event in events]
    assert "clarification" in types
    assert types[-1] == "run.completed"
    clarification = next(event for event in events if event["type"] == "clarification")
    slots = {question["slot"] for question in clarification["payload"]["questions"]}
    assert "dedup_order_by_column" in slots
    assert events[-1]["payload"]["status"] == "INTERRUPTED_CLARIFICATION"
