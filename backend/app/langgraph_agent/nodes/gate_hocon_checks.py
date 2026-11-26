"""确定性静态门禁：HOCON 结构解析与零明文凭据检查。"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any, Final

from pyhocon import ConfigFactory
from pyhocon.config_tree import ConfigSubstitution, ConfigTree, ConfigValues
from pyhocon.exceptions import ConfigException
from pyparsing import ParseBaseException

from app.core.crypto_canonical import compute_sha256_hex
from app.langgraph_agent.nodes.gate_models import GateIssue, GateIssueCode, GateSeverity
from app.schemas.etl_plan import EtlPlan
from app.services.hocon_compiler import (
    SOURCE_CREDENTIAL_PLACEHOLDER,
    TARGET_CREDENTIAL_PLACEHOLDER,
    HoconCompilationError,
    HoconPluginBlock,
    iter_hocon_plugin_blocks,
)

__all__ = [
    "HOCON_PARSE_EXCEPTIONS",
    "check_credentials",
    "check_structure",
    "compute_ast_digest",
    "node_str",
    "parse_block_node",
    "plan_contains_plaintext_credential",
    "safe_blocks",
]

_SECTION_ORDER: Final[tuple[str, ...]] = ("env", "source", "transform", "sink")
_PASSWORD_ASSIGNMENT_RE = re.compile(r"(?im)^[ \t]*password[ \t]*=[ \t]*(?P<value>[^\n#]+?)[ \t]*$")
_URL_CREDENTIAL_RE = re.compile(r"(?i)[?&](?:password|pwd)=[^&\s\"']+")
_JDBC_USERINFO_RE = re.compile(r"(?i)jdbc:[a-z0-9]+://[^\s\"'/]+:[^\s\"'/]+@")
_PLAN_CREDENTIAL_RE = re.compile(
    r"(?i)\b(?:password|passwd|pwd|secret[_-]?key|access[_-]?token|api[_-]?key)\b"
    r"\s*[\"']?\s*[:=]\s*[\"']?(?P<value>[^\s,;}\"'&]+)"
)
_CREDENTIAL_KEY_RE = re.compile(r"(?i)(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)")
_MANAGED_PLACEHOLDER_RE = re.compile(r"^\$\{(?:SECRET_[A-Z0-9_]+|secret://[^}\s]+)\}$")
HOCON_PARSE_EXCEPTIONS: Final[tuple[type[BaseException], ...]] = (
    HoconCompilationError,
    ConfigException,
    ParseBaseException,
    ValueError,
    TypeError,
)


def safe_blocks(hocon_text: str) -> tuple[HoconPluginBlock, ...]:
    return iter_hocon_plugin_blocks(hocon_text)


def parse_block_node(block: HoconPluginBlock) -> tuple[ConfigTree | None, GateIssue | None]:
    try:
        parsed = ConfigFactory.parse_string(
            f"{block.plugin} {{ {block.body} }}",
            resolve=False,
        )
        node = parsed.get(block.plugin)
    except HOCON_PARSE_EXCEPTIONS as exc:
        return None, GateIssue(
            code=GateIssueCode.ERR_HOCON_BLOCK_PARSE_ERROR,
            message=f"{block.section}.{block.plugin} 插件块无法解析：{type(exc).__name__}",
            severity=GateSeverity.ERROR,
            location=f"{block.section}.{block.plugin}",
            repairable=True,
        )
    if not isinstance(node, ConfigTree):
        return None, GateIssue(
            code=GateIssueCode.ERR_HOCON_BLOCK_PARSE_ERROR,
            message=f"{block.section}.{block.plugin} 插件块不是对象",
            severity=GateSeverity.ERROR,
            location=f"{block.section}.{block.plugin}",
            repairable=True,
        )
    return node, None


def node_str(node: ConfigTree | None, key: str) -> str | None:
    if node is None:
        return None
    value = node.get(key)
    return value.strip() if isinstance(value, str) else None


def _normalized_text(hocon_text: str) -> str:
    normalized_newlines = hocon_text.replace("\r\n", "\n").replace("\r", "\n")
    return "\n".join(line.strip() for line in normalized_newlines.splitlines() if line.strip())


def compute_ast_digest(
    hocon_text: str,
    blocks: Sequence[HoconPluginBlock],
) -> str:
    """对 HOCON 的规范化文本与插件块骨架计算 SHA256 指纹。

    规范化会忽略纯缩进/空行差异（等价于 AST 归一化），但任何字段、SQL 或插件顺序变化
    都会改变指纹，供 ``pipeline_versions`` / 证据账本绑定制品内容。
    """
    skeleton = [
        {
            "section": block.section,
            "plugin": block.plugin,
            "body": _normalized_text(block.body),
        }
        for block in blocks
    ]
    return compute_sha256_hex(
        {
            "hocon_normalized": _normalized_text(hocon_text),
            "plugin_skeleton": skeleton,
        }
    )


def _section_present(hocon_text: str, section: str) -> bool:
    return bool(re.search(rf"(?m)^[ \t]*{re.escape(section)}[ \t]*\{{", hocon_text))


def _block_for_offset(
    blocks: Sequence[HoconPluginBlock],
    offset: int,
) -> HoconPluginBlock | None:
    for block in blocks:
        if block.start <= offset <= block.end:
            return block
    return None


def check_structure(
    hocon_text: str,
    blocks: Sequence[HoconPluginBlock],
    plan: EtlPlan,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    missing_sections = [name for name in _SECTION_ORDER if not _section_present(hocon_text, name)]
    if missing_sections:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_SECTION_MISSING,
                message=f"HOCON 缺少必需段落：{missing_sections}",
                severity=GateSeverity.ERROR,
                location="hocon",
                repairable=True,
            )
        )

    source_blocks = [block for block in blocks if block.section == "source"]
    transform_blocks = [block for block in blocks if block.section == "transform"]
    sink_blocks = [block for block in blocks if block.section == "sink"]

    if len(source_blocks) != len(plan.source_tables):
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_SOURCE_COUNT_MISMATCH,
                message=(
                    f"source 插件块数量 {len(source_blocks)} 与计划源表数量 "
                    f"{len(plan.source_tables)} 不一致"
                ),
                severity=GateSeverity.ERROR,
                location="source",
                repairable=True,
            )
        )
    if len(sink_blocks) != 2:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_SINK_TARGET_MISMATCH,
                message=f"sink 必须同时包含有效数据与错误分流两个目标，实际 {len(sink_blocks)} 个",
                severity=GateSeverity.ERROR,
                location="sink",
                repairable=True,
            )
        )
    if len(transform_blocks) != 3:
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_HOCON_TRANSFORM_VIEWS_MISSING,
                message=f"transform 必须包含三路 SQL 视图，实际 {len(transform_blocks)} 个",
                severity=GateSeverity.ERROR,
                location="transform",
                repairable=True,
            )
        )
    return issues


def _normalize_hocon_scalar(value: Any) -> str:
    """将 pyhocon ConfigTree 叶子值归一化为字符串，保留 ${...} 占位符原文。"""
    if isinstance(value, ConfigSubstitution):
        return f"${{{value.variable}}}"
    if isinstance(value, ConfigValues):
        return "".join(_normalize_hocon_scalar(token) for token in value.tokens)
    if value is None:
        return ""
    return str(value).strip().strip('"').strip("'").strip()


def _is_managed_placeholder(value: str) -> bool:
    return bool(_MANAGED_PLACEHOLDER_RE.fullmatch(value.strip()))


def _scan_config_tree_credentials(
    node: Any,
    *,
    path: str,
    section: str | None,
    block_plugin: str | None,
    block_id: int | None,
    covered_blocks: set[int],
    issues: list[GateIssue],
    seen_locations: set[tuple[str, str]],
) -> None:
    """递归遍历 HOCON ConfigTree，拦截所有敏感键的非受管凭据（不区分大小写）。"""
    if isinstance(node, (ConfigTree, Mapping)):
        for raw_key, child in node.items():
            key = str(raw_key).strip().strip('"').strip("'")
            child_path = f"{path}.{key}" if path else key
            if isinstance(child, (ConfigTree, Mapping)):
                next_section = section
                next_plugin = block_plugin
                if path == "" and key in _SECTION_ORDER:
                    next_section = key
                elif path in {"source", "sink", "transform", "env"} and section is not None:
                    next_plugin = key
                _scan_config_tree_credentials(
                    child,
                    path=child_path,
                    section=next_section,
                    block_plugin=next_plugin,
                    block_id=block_id,
                    covered_blocks=covered_blocks,
                    issues=issues,
                    seen_locations=seen_locations,
                )
                continue
            if isinstance(child, list):
                for idx, item in enumerate(child):
                    item_path = f"{child_path}[{idx}]"
                    if isinstance(item, (ConfigTree, Mapping, list)):
                        _scan_config_tree_credentials(
                            item,
                            path=item_path,
                            section=section,
                            block_plugin=block_plugin,
                            block_id=block_id,
                            covered_blocks=covered_blocks,
                            issues=issues,
                            seen_locations=seen_locations,
                        )
                    elif _CREDENTIAL_KEY_RE.search(key):
                        normalized = _normalize_hocon_scalar(item)
                        if not _is_managed_placeholder(normalized):
                            loc = (
                                f"{section}.{block_plugin}"
                                if section and block_plugin
                                else child_path
                            )
                            sig = (GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, child_path)
                            if sig not in seen_locations:
                                seen_locations.add(sig)
                                issues.append(
                                    GateIssue(
                                        code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                                        message=(
                                            f"{loc} 的敏感配置项 {key} 不是受管占位符"
                                            "（值已隐去，严禁明文凭据进入 HOCON）"
                                        ),
                                        severity=GateSeverity.P0_BLOCKED,
                                        location=loc,
                                        repairable=False,
                                    )
                                )
                continue

            if not _CREDENTIAL_KEY_RE.search(key):
                continue

            normalized = _normalize_hocon_scalar(child)
            loc = f"{section}.{block_plugin}" if section and block_plugin else child_path
            if key.lower() == "password" and block_id is not None:
                covered_blocks.add(block_id)

            if key.lower() == "password" and section in {"source", "sink"}:
                expected = (
                    SOURCE_CREDENTIAL_PLACEHOLDER
                    if section == "source"
                    else TARGET_CREDENTIAL_PLACEHOLDER
                )
                wrong = (
                    TARGET_CREDENTIAL_PLACEHOLDER
                    if section == "source"
                    else SOURCE_CREDENTIAL_PLACEHOLDER
                )
                if normalized == expected:
                    continue
                if normalized == wrong:
                    sig = (GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISMATCH.value, loc)
                    if sig not in seen_locations:
                        seen_locations.add(sig)
                        issues.append(
                            GateIssue(
                                code=GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISMATCH,
                                message=(
                                    f"{loc} 使用了错误的凭据占位符"
                                    "（源/目标凭据不得互换）"
                                ),
                                severity=GateSeverity.P0_BLOCKED,
                                location=loc,
                                repairable=False,
                            )
                        )
                    continue

            if key.lower() == "password" and section not in {"source", "sink", None}:
                sig = (GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, child_path)
                if sig not in seen_locations:
                    seen_locations.add(sig)
                    issues.append(
                        GateIssue(
                            code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                            message=f"{section} 段落中不允许出现 password 赋值",
                            severity=GateSeverity.P0_BLOCKED,
                            location=loc,
                            repairable=False,
                        )
                    )
                continue

            if not _is_managed_placeholder(normalized):
                sig = (GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, child_path)
                if sig not in seen_locations:
                    seen_locations.add(sig)
                    issues.append(
                        GateIssue(
                            code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                            message=(
                                f"{loc} 的敏感配置项 {key} 不是受管占位符"
                                "（值已隐去，严禁明文凭据进入 HOCON）"
                            ),
                            severity=GateSeverity.P0_BLOCKED,
                            location=loc,
                            repairable=False,
                        )
                    )


def check_credentials(
    hocon_text: str,
    blocks: Sequence[HoconPluginBlock],
    *,
    parsed_tree: ConfigTree | None = None,
    block_nodes: Mapping[int, ConfigTree | None] | None = None,
) -> list[GateIssue]:
    issues: list[GateIssue] = []
    assignments = list(_PASSWORD_ASSIGNMENT_RE.finditer(hocon_text))

    covered: set[int] = set()
    seen_locations: set[tuple[str, str]] = set()
    for match in assignments:
        block = _block_for_offset(blocks, match.start())
        value = match.group("value").strip().strip('"').strip("'").strip()
        if block is None:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                    message="password 赋值出现在任何插件块之外",
                    severity=GateSeverity.P0_BLOCKED,
                    location="hocon",
                    repairable=False,
                )
            )
            continue
        covered.add(id(block))
        loc = f"{block.section}.{block.plugin}"
        if block.section == "source":
            expected = SOURCE_CREDENTIAL_PLACEHOLDER
            wrong = TARGET_CREDENTIAL_PLACEHOLDER
        elif block.section == "sink":
            expected = TARGET_CREDENTIAL_PLACEHOLDER
            wrong = SOURCE_CREDENTIAL_PLACEHOLDER
        else:
            seen_locations.add((GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, f"{loc}.password"))
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                    message=f"{block.section} 段落中不允许出现 password 赋值",
                    severity=GateSeverity.P0_BLOCKED,
                    location=loc,
                    repairable=False,
                )
            )
            continue
        if value == expected:
            continue
        if value == wrong:
            seen_locations.add((GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISMATCH.value, loc))
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISMATCH,
                    message=(
                        f"{loc} 使用了错误的凭据占位符"
                        "（源/目标凭据不得互换）"
                    ),
                    severity=GateSeverity.P0_BLOCKED,
                    location=loc,
                    repairable=False,
                )
            )
            continue
        seen_locations.add((GateIssueCode.ERR_PLAINTEXT_CREDENTIAL.value, f"{loc}.password"))
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                message=(
                    f"{loc} 的 password 不是受管占位符"
                    "（值已隐去，严禁明文凭据进入 HOCON）"
                ),
                severity=GateSeverity.P0_BLOCKED,
                location=loc,
                repairable=False,
            )
        )

    # 递归扫描 ConfigTree（覆盖冒号语法、引号键、同行多属性及所有敏感键名）
    if block_nodes is not None:
        for block in blocks:
            node = block_nodes.get(id(block))
            if node is not None:
                _scan_config_tree_credentials(
                    node,
                    path=f"{block.section}.{block.plugin}",
                    section=block.section,
                    block_plugin=block.plugin,
                    block_id=id(block),
                    covered_blocks=covered,
                    issues=issues,
                    seen_locations=seen_locations,
                )
    if parsed_tree is not None:
        _scan_config_tree_credentials(
            parsed_tree,
            path="",
            section=None,
            block_plugin=None,
            block_id=None,
            covered_blocks=covered,
            issues=issues,
            seen_locations=seen_locations,
        )

    for block in blocks:
        if block.section not in {"source", "sink"}:
            continue
        if id(block) not in covered:
            issues.append(
                GateIssue(
                    code=GateIssueCode.ERR_CREDENTIAL_PLACEHOLDER_MISSING,
                    message=f"{block.section}.{block.plugin} 缺少 password 占位符",
                    severity=GateSeverity.ERROR,
                    location=f"{block.section}.{block.plugin}",
                    repairable=True,
                )
            )

    if _URL_CREDENTIAL_RE.search(hocon_text) or _JDBC_USERINFO_RE.search(hocon_text):
        issues.append(
            GateIssue(
                code=GateIssueCode.ERR_PLAINTEXT_CREDENTIAL,
                message="HOCON 中的 JDBC URL 疑似内嵌明文凭据（已隐去具体内容）",
                severity=GateSeverity.P0_BLOCKED,
                location="hocon.source.url",
                repairable=False,
            )
        )
    return issues


def plan_contains_plaintext_credential(plan: EtlPlan) -> bool:
    serialized = json.dumps(plan.model_dump(mode="json"), ensure_ascii=False)
    if _JDBC_USERINFO_RE.search(serialized):
        return True
    for match in _PLAN_CREDENTIAL_RE.finditer(serialized):
        value = match.group("value")
        if not value.startswith("${SECRET_"):
            return True
    return False
