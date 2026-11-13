<script setup lang="ts">
import { Handle, Position, VueFlow, useVueFlow } from '@vue-flow/core'
import { MarkerType, type Edge, type Node } from '@vue-flow/core'
import { computed, nextTick, ref, watch } from 'vue'

import type { DagGraph, DagNode, DagNodeKind } from '@/api/studio'

import '@vue-flow/core/dist/style.css'
import '@vue-flow/core/dist/theme-default.css'

const props = withDefaults(
  defineProps<{
    dag: DagGraph | null
    loading?: boolean
  }>(),
  { loading: false },
)

const NODE_WIDTH = 220
const ROW_HEIGHT = 102

const KIND_LABEL: Record<DagNodeKind, string> = {
  SOURCE: 'SOURCE',
  TRANSFORM: 'TRANSFORM',
  SINK: 'SHADOW SINK',
  ERROR_SINK: 'ERROR SINK',
}

const KIND_META: Record<DagNodeKind, string> = {
  SOURCE: '只读源表',
  TRANSFORM: '确定性 SQL 视图',
  SINK: '影子表写入',
  ERROR_SINK: '错误分流表',
}

const { fitView, zoomIn, zoomOut } = useVueFlow()
const ready = ref(false)

function kindLabel(kind: unknown): string {
  return KIND_LABEL[kind as DagNodeKind] ?? 'NODE'
}

function nodeLayer(node: DagNode): number {
  if (node.id.startsWith('source:')) return 0
  if (node.id === 'transform:joined') return 1
  if (node.id.startsWith('transform:')) return 2
  if (node.id.startsWith('sink:')) return 3
  return 1
}

function nodeMeta(node: DagNode): string {
  const data = node.data ?? {}
  if (node.kind === 'SOURCE') {
    return String(data.table ?? '源表')
  }
  if (node.id === 'transform:joined') {
    const parts: string[] = []
    if (Array.isArray(data.partition_keys) && data.partition_keys.length > 0) {
      parts.push(`去重键 ${data.partition_keys.join(', ')}`)
    }
    if (data.order_by_column) {
      parts.push(`${String(data.order_by_column)} ${String(data.order_direction ?? 'DESC')}`)
    }
    return parts.join(' · ') || KIND_META[node.kind]
  }
  if (node.id === 'transform:valid') {
    return '满足质量契约的有效记录'
  }
  if (node.id === 'transform:error') {
    return `错误表 ${String(data.error_table ?? '')}`
  }
  if (node.kind === 'SINK') {
    return `写入模式 ${String(data.write_mode ?? 'SHADOW_ATOMIC_SWAP')}`
  }
  if (node.kind === 'ERROR_SINK') {
    return String(data.table ?? '错误分流')
  }
  return KIND_META[node.kind]
}

const flowNodes = computed<Node[]>(() => {
  const graph = props.dag
  if (!graph) {
    return []
  }
  const groups = new Map<number, DagNode[]>()
  for (const node of graph.nodes) {
    const layer = nodeLayer(node)
    const bucket = groups.get(layer) ?? []
    bucket.push(node)
    groups.set(layer, bucket)
  }
  const maxRows = Math.max(...Array.from(groups.values(), (bucket) => bucket.length), 1)

  const nodes: Node[] = []
  for (const [layer, bucket] of Array.from(groups.entries()).sort((a, b) => a[0] - b[0])) {
    const offset = ((maxRows - bucket.length) * ROW_HEIGHT) / 2
    bucket.forEach((node, index) => {
      nodes.push({
        id: node.id,
        type: 'etl',
        position: {
          x: 24 + layer * 272,
          y: 18 + offset + index * ROW_HEIGHT,
        },
        width: NODE_WIDTH,
        draggable: true,
        selectable: true,
        data: {
          label: node.label,
          kind: node.kind,
          meta: nodeMeta(node),
          raw: node.data,
        },
      })
    })
  }
  return nodes
})

const flowEdges = computed<Edge[]>(() => {
  const graph = props.dag
  if (!graph) {
    return []
  }
  return graph.edges.map((edge) => {
    const rejected = edge.label === 'rejected'
    const accepted = edge.label === 'accepted'
    const write = edge.label === 'write'
    const color = rejected
      ? '#ef4444'
      : accepted
        ? '#10b981'
        : write
          ? '#6366f1'
          : '#94a3b8'
    return {
      id: edge.id,
      source: edge.source,
      target: edge.target,
      label: edge.label,
      type: 'smoothstep',
      animated: rejected,
      markerEnd: MarkerType.ArrowClosed,
      style: { stroke: color, strokeWidth: 1.6 },
      labelStyle: { fill: color, fontSize: 9, fontWeight: 700 },
      labelBgStyle: { fill: '#ffffff', fillOpacity: 0.92 },
      labelBgPadding: [3, 1],
      labelBgBorderRadius: 3,
    }
  })
})

function handleInit(): void {
  ready.value = true
  void nextTick(() => fitView({ padding: 0.16 }))
}

function handleFit(): void {
  void fitView({ padding: 0.16, duration: 240 })
}

watch(
  () => props.dag,
  () => {
    if (!ready.value || !props.dag) {
      return
    }
    void nextTick(() => fitView({ padding: 0.16, duration: 240 }))
  },
  { deep: true },
)
</script>

<template>
  <div class="dag-canvas-wrap">
    <div class="dag-toolbar">
      <div class="dag-title">
        <span class="dag-live" />
        <strong>DAG 拓扑</strong>
        <span class="dag-sub">
          {{ flowNodes.length }} 节点 · {{ flowEdges.length }} 连线
        </span>
      </div>
      <div class="dag-legend">
        <span><i class="dot source" />源表</span>
        <span><i class="dot transform" />转换</span>
        <span><i class="dot sink" />影子表</span>
        <span><i class="dot error" />错误表</span>
      </div>
      <div class="dag-controls">
        <button type="button" title="缩小" @click="zoomOut()">−</button>
        <button type="button" title="适应画布" @click="handleFit">适配</button>
        <button type="button" title="放大" @click="zoomIn()">＋</button>
      </div>
    </div>

    <div v-if="loading" class="dag-loading">
      <span class="dag-spinner" />
      正在构建 DAG 拓扑…
    </div>

    <div v-else-if="!dag || flowNodes.length === 0" class="dag-empty">
      <span class="dag-empty-glyph">
        <svg viewBox="0 0 24 24" aria-hidden="true">
          <path
            d="M4 6h5v4H4zM15 4h5v4h-5zM15 16h5v4h-5zM9 8h6M9 8v10h6"
            fill="none"
            stroke="currentColor"
            stroke-width="1.5"
            stroke-linecap="round"
            stroke-linejoin="round"
          />
        </svg>
      </span>
      <strong>等待候选方案</strong>
      <p>完成澄清并生成候选 EtlPlan 后，这里会渲染 Source → Join/Dedup → Shadow/Error Sink 拓扑。</p>
    </div>

    <div v-else class="dag-flow">
      <VueFlow
        :nodes="flowNodes"
        :edges="flowEdges"
        :fit-view-on-init="false"
        :min-zoom="0.25"
        :max-zoom="1.8"
        :nodes-connectable="false"
        :elements-selectable="true"
        :default-edge-options="{ type: 'smoothstep' }"
        class="etl-flow"
        @init="handleInit"
      >
        <template #node-etl="nodeProps">
          <div
            class="etl-node"
            :class="`etl-kind-${String(nodeProps.data.kind).toLowerCase()}`"
          >
            <Handle
              v-if="nodeProps.data.kind !== 'SOURCE'"
              type="target"
              :position="Position.Left"
              class="etl-handle"
            />
            <div class="etl-node-top">
              <span class="etl-kind-badge">{{ kindLabel(nodeProps.data.kind) }}</span>
              <span class="etl-node-glow" />
            </div>
            <strong class="etl-node-title">{{ nodeProps.data.label }}</strong>
            <span class="etl-node-meta">{{ nodeProps.data.meta }}</span>
            <Handle
              v-if="nodeProps.data.kind !== 'SINK' && nodeProps.data.kind !== 'ERROR_SINK'"
              type="source"
              :position="Position.Right"
              class="etl-handle"
            />
          </div>
        </template>
      </VueFlow>
    </div>
  </div>
</template>

<style scoped>
.dag-canvas-wrap {
  position: relative;
  overflow: hidden;
  border: 1px solid var(--border);
  border-radius: 12px;
  background:
    radial-gradient(circle at 1px 1px, #dfe5f1 1px, transparent 1px) 0 0 / 18px 18px,
    linear-gradient(180deg, #fbfcff, #f7f9ff);
}

.dag-toolbar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
  padding: 8px 11px;
  border-bottom: 1px solid var(--border);
  background: rgba(255, 255, 255, 0.82);
  backdrop-filter: blur(8px);
}

.dag-title {
  display: flex;
  align-items: center;
  gap: 6px;
  min-width: 0;
}

.dag-live {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.14);
}

.dag-title strong {
  font-size: 11px;
  color: var(--ink-800);
}

.dag-sub {
  font-size: 9px;
  color: var(--slate-400);
  font-family: var(--font-mono);
}

.dag-legend {
  display: flex;
  align-items: center;
  gap: 10px;
  flex-wrap: wrap;
}

.dag-legend span {
  display: inline-flex;
  align-items: center;
  gap: 4px;
  font-size: 8.5px;
  color: var(--slate-500);
}

.dag-legend .dot {
  width: 6px;
  height: 6px;
  border-radius: 2px;
}

.dot.source {
  background: #0ea5e9;
}

.dot.transform {
  background: #6366f1;
}

.dot.sink {
  background: #10b981;
}

.dot.error {
  background: #ef4444;
}

.dag-controls {
  display: inline-flex;
  align-items: center;
  gap: 2px;
  padding: 2px;
  border: 1px solid var(--slate-200);
  border-radius: 7px;
  background: #fff;
}

.dag-controls button {
  min-width: 25px;
  height: 23px;
  border: none;
  border-radius: 5px;
  background: transparent;
  color: var(--slate-600);
  font-size: 10px;
  font-weight: 700;
  cursor: pointer;
}

.dag-controls button:hover {
  background: var(--brand-soft);
  color: var(--brand-600);
}

.dag-flow,
.etl-flow {
  width: 100%;
  height: 350px;
}

.dag-loading,
.dag-empty {
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  gap: 6px;
  height: 350px;
  padding: 20px;
  text-align: center;
}

.dag-loading {
  flex-direction: row;
  gap: 8px;
  font-size: 11px;
  color: var(--slate-500);
}

.dag-spinner {
  width: 13px;
  height: 13px;
  border: 2px solid #c7d2fe;
  border-top-color: var(--brand);
  border-radius: 50%;
  animation: dag-spin 0.8s linear infinite;
}

.dag-empty strong {
  font-size: 12.5px;
  color: var(--ink-800);
}

.dag-empty p {
  max-width: 40ch;
  margin: 0;
  font-size: 10.5px;
  line-height: 1.55;
  color: var(--slate-500);
}

.dag-empty-glyph {
  display: grid;
  place-items: center;
  width: 42px;
  height: 42px;
  border-radius: 12px;
  background: var(--brand-soft);
  color: var(--brand-600);
}

.dag-empty-glyph svg {
  width: 22px;
  height: 22px;
}

/* Vue Flow 节点插槽（slot 内容继承父组件 scope） */
.etl-node {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 2px;
  width: 220px;
  padding: 8px 10px 9px;
  border: 1px solid var(--slate-200);
  border-left: 3px solid #94a3b8;
  border-radius: 10px;
  background: #fff;
  box-shadow: 0 8px 18px -14px rgba(15, 23, 42, 0.45);
  cursor: grab;
}

.etl-node:active {
  cursor: grabbing;
}

.etl-kind-source {
  border-left-color: #0ea5e9;
}

.etl-kind-transform {
  border-left-color: #6366f1;
}

.etl-kind-sink {
  border-left-color: #10b981;
}

.etl-kind-error_sink {
  border-left-color: #ef4444;
}

.etl-node-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}

.etl-kind-badge {
  font-size: 7.5px;
  font-weight: 800;
  letter-spacing: 0.08em;
  color: var(--slate-500);
}

.etl-kind-source .etl-kind-badge {
  color: #0369a1;
}

.etl-kind-transform .etl-kind-badge {
  color: #4338ca;
}

.etl-kind-sink .etl-kind-badge {
  color: #047857;
}

.etl-kind-error_sink .etl-kind-badge {
  color: #b91c1c;
}

.etl-node-glow {
  width: 5px;
  height: 5px;
  border-radius: 50%;
  background: currentColor;
  opacity: 0.7;
}

.etl-kind-source .etl-node-glow {
  color: #0ea5e9;
}

.etl-kind-transform .etl-node-glow {
  color: #6366f1;
}

.etl-kind-sink .etl-node-glow {
  color: #10b981;
}

.etl-kind-error_sink .etl-node-glow {
  color: #ef4444;
}

.etl-node-title {
  overflow: hidden;
  font-size: 11px;
  font-weight: 800;
  color: var(--ink-900);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.etl-node-meta {
  overflow: hidden;
  font-size: 8.5px;
  color: var(--slate-500);
  text-overflow: ellipsis;
  white-space: nowrap;
}

.etl-handle {
  width: 7px;
  height: 7px;
  border: 1.5px solid #fff;
  background: #94a3b8;
}

.etl-kind-source .etl-handle {
  background: #0ea5e9;
}

.etl-kind-transform .etl-handle {
  background: #6366f1;
}

.etl-kind-sink .etl-handle {
  background: #10b981;
}

.etl-kind-error_sink .etl-handle {
  background: #ef4444;
}

:deep(.vue-flow__node-etl) {
  width: 220px;
  padding: 0;
  border: none;
  background: transparent;
  box-shadow: none;
}

:deep(.vue-flow__node-etl.selected) {
  box-shadow: none;
}

:deep(.vue-flow__node-etl.selected .etl-node) {
  border-color: var(--brand);
  box-shadow: 0 0 0 3px rgba(79, 70, 229, 0.14);
}

:deep(.vue-flow__edge-text) {
  font-family: var(--font-sans);
}

:deep(.vue-flow__attribution) {
  display: none;
}

@keyframes dag-spin {
  to {
    transform: rotate(360deg);
  }
}

@media (max-width: 760px) {
  .dag-flow,
  .etl-flow,
  .dag-loading,
  .dag-empty {
    height: 300px;
  }

  .dag-legend {
    display: none;
  }
}
</style>
