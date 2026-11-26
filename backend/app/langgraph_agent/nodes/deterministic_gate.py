"""确定性静态门禁（Deterministic Static Gate）。

本模块是 LangGraph 与 Harness 安全内核之间的**确定性**质检边界：门禁绝不调用 LLM，
只依据 ``EtlPlan``、SeaTunnel HOCON 文本、已探查的元数据快照与 ``QualityContract``
做六类硬检查，任何失败都会以结构化 ``GateIssue`` 返回，供自动修复节点或人工澄清使用。

六类硬检查（与任务卡 T3.2 一一对应）：

1. **HOCON AST 语法与结构**：``pyhocon`` 解析 + 插件块提取，校验 ``env`` / ``source`` /
   ``transform`` / ``sink`` 完整、三路 transform 视图串联正确、``sink`` 同时指向
   影子表（或 APPEND 模式下的正式表）与错误表；
2. **零明文凭据**：``source`` 端口令只允许 ``${SECRET_SOURCE_PASSWORD}``，``sink`` 端口令
   只允许 ``${SECRET_TARGET_PASSWORD}``；HOCON 与 ``EtlPlan`` 中任何疑似明文密码/带凭据
   JDBC URL 均判为 ``P0_BLOCKED``；
3. **源端/目标端 Schema 对齐**：映射引用的源字段、目标字段必须真实存在，且
   ``VARCHAR -> DECIMAL/BIGINT`` 等跨族写入必须存在显式 ``CAST`` / ``TRY_CAST``；
4. **高危 SQL / 越权 DDL 拦截（P0）**：用 ``sqlglot`` 解析全部 transform SQL、字段表达式、
   Join 附加谓词与质量规则表达式，出现 ``DROP`` / ``TRUNCATE`` / ``GRANT`` / ``ALTER`` /
   ``DELETE`` / ``UPDATE`` 或多语句注入立即 ``P0_BLOCKED``；
5. **主键去重完整性**：多表 Join 且目标表存在主键时，``dedup_strategy`` 必须覆盖全部主键列，
   且 HOCON 中确实生成了对应 ``ROW_NUMBER()`` 窗口与去重过滤；
6. **敏感 PII 字段受控映射**：源端 PII 列被写入目标表却未配置脱敏转换、也未声明安全豁免时，
   生成安全审批警示（warning），不阻断门禁。

安全约束：任何 ``GateIssue.message`` 都不得包含明文凭据；凭据检查只报告代码、位置与
占位符名称。
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from pyhocon.config_tree import ConfigTree

from app.langgraph_agent.llm_provider import detect_dedup_intent
from app.langgraph_agent.nodes.gate_hocon_checks import (
    HOCON_PARSE_EXCEPTIONS,
    check_credentials,
    check_structure,
    compute_ast_digest,
    parse_block_node,
    plan_contains_plaintext_credential,
    safe_blocks,
)
from app.langgraph_agent.nodes.gate_models import (
    GateIssue,
    GateIssueCode,
    GateSeverity,
    GateValidationResult,
)
from app.langgraph_agent.nodes.gate_schema_checks import (
    as_sequence,
    check_dedup_strategy,
    check_pii_masking,
    check_schema_alignment,
    resolve_profiles,
)
from app.langgraph_agent.nodes.gate_sql_checks import (
    check_quality_binding,
    check_sql_safety,
    check_view_wiring,
    source_queries,
    transform_queries,
)
from app.schemas.etl_plan import EtlPlan, QualityContract
from app.services.hocon_compiler import HoconPluginBlock, parse_hocon_template

__all__ = [
    "DeterministicStaticGate",
    "GateIssue",
    "GateIssueCode",
    "GateSeverity",
    "GateValidationResult",
]


class DeterministicStaticGate:
    """确定性静态门禁：不依赖 LLM，仅依据制品与元数据做六类硬检查。"""

    @classmethod
    def validate(
        cls,
        etl_plan: EtlPlan,
        hocon_text: str,
        source_profiles: Sequence[Any],
        target_profile: Any,
        quality_contract: QualityContract,
        *,
        intent_text: str | None = None,
    ) -> GateValidationResult:
        if not isinstance(etl_plan, EtlPlan):
            raise TypeError("etl_plan 必须是 EtlPlan 实例")
        if not isinstance(hocon_text, str):
            raise TypeError("hocon_text 必须是字符串")
        if not isinstance(quality_contract, QualityContract):
            raise TypeError("quality_contract 必须是 QualityContract 实例")

        errors: list[GateIssue] = []
        warnings: list[GateIssue] = []

        blocks: tuple[HoconPluginBlock, ...] = ()
        try:
            blocks = safe_blocks(hocon_text)
        except (TypeError, ValueError):
            blocks = ()
        ast_digest = compute_ast_digest(hocon_text, blocks)

        parsed_tree: ConfigTree | None = None
        try:
            parsed_tree = parse_hocon_template(hocon_text)
        except HOCON_PARSE_EXCEPTIONS as exc:
            errors.append(
                GateIssue(
                    code=GateIssueCode.ERR_HOCON_PARSE_ERROR,
                    message=f"HOCON 无法被 pyhocon 解析：{type(exc).__name__}",
                    severity=GateSeverity.ERROR,
                    location="hocon",
                    repairable=True,
                )
            )

        nodes: dict[int, ConfigTree | None] = {}
        for block in blocks:
            node, issue = parse_block_node(block)
            nodes[id(block)] = node
            if issue is not None:
                errors.append(issue)

        errors.extend(check_structure(hocon_text, blocks, etl_plan))
        errors.extend(
            check_credentials(
                hocon_text,
                blocks,
                parsed_tree=parsed_tree,
                block_nodes=nodes,
            )
        )
        if plan_contains_plaintext_credential(etl_plan):
            errors.append(
                GateIssue(
                    code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                    message="EtlPlan 中检测到疑似明文凭据（值已隐去）",
                    severity=GateSeverity.P0_BLOCKED,
                    location="etl_plan",
                    repairable=False,
                )
            )

        t_queries = transform_queries(blocks, nodes)
        s_queries = source_queries(blocks, nodes)
        errors.extend(check_view_wiring(blocks, nodes, etl_plan))
        errors.extend(check_sql_safety(etl_plan, quality_contract, t_queries, s_queries))
        errors.extend(check_quality_binding(t_queries, etl_plan, quality_contract))

        source_views, target_view, profile_issues = resolve_profiles(
            etl_plan,
            as_sequence(source_profiles, field_name="source_profiles"),
            target_profile,
        )
        errors.extend(profile_issues)
        errors.extend(check_schema_alignment(etl_plan, source_views, target_view))

        dedup_errors, dedup_warnings = check_dedup_strategy(
            etl_plan,
            target_view,
            t_queries,
            s_queries,
            dedup_intent=detect_dedup_intent(intent_text),
        )
        errors.extend(dedup_errors)
        warnings.extend(dedup_warnings)
        warnings.extend(check_pii_masking(etl_plan, source_views))

        p0_errors = [issue for issue in errors if issue.severity is GateSeverity.P0_BLOCKED]
        can_auto_repair = (
            bool(errors) and not p0_errors and all(issue.repairable for issue in errors)
        )
        return GateValidationResult(
            passed=not errors,
            errors=errors,
            warnings=warnings,
            ast_digest=ast_digest,
            can_auto_repair=can_auto_repair,
        )
