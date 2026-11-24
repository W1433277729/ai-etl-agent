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

// 显式绑定同一个 flow id，避免父组件 setup 阶段 useVueFlow() 与 <VueFlow> 实例不一致，
// 导致 fitView / zoom 操作作用在未挂载的 store 上。
const FLOW_ID = 'etl-dag-flow'
const { fitView, zoomIn, zoomOut, updateNodeDimensions } = useVueFlow(FLOW_ID)
const ready = ref(false)
const wrapEl = ref<HTMLElement | null>(null)

/**
 * Vue Flow 依赖 ResizeObserver 写入节点尺寸，尺寸为 0 时节点保持 hidden 且 fitView 直接跳过。
 * 在部分容器/宿主环境下首帧测量不会触发，这里在渲染后主动补一次节点尺寸测量。
 */
function measureNodes(): void {
  const root = wrapEl.value
  if (!root) return
  const updates = Array.from(root.querySelectorAll<HTMLDivElement>('.vue-flow__node'))
    .map((element) => ({
      id: element.dataset.id ?? '',
      nodeElement: element,
      forceUpdate: true,
    }))
    .filter((update) => update.id)
  if (updates.length > 0) {
    updateNodeDimensions(updates)
  }
}

function fitAfterRender(duration = 200): void {
  void nextTick(() => {
    window.setTimeout(() => {
      if (!ready.value) return
      measureNodes()
      window.setTimeout(() => {
        if (ready.value) void fitView({ padding: 0.18, duration })
      }, 80)
    }, 90)
  })
}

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
          ? '#1d4ed8'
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
      labelStyle: { fill: color, fontSize: 10, fontWeight: 700 },
      labelBgStyle: { fill: '#ffffff', fillOpacity: 0.92 },
      labelBgPadding: [3, 1],
      labelBgBorderRadius: 3,
    }
  })
})

function handleInit(): void {
  ready.value = true
  fitAfterRender(200)
}

function handleNodesInitialized(): void {
  fitAfterRender(0)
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
    // 新候选方案可能扩展为四层拓扑；等节点渲染并完成测量后再适配画布。
    fitAfterRender(240)
  },
  { deep: true },
)
</script>

<template>
  <div ref="wrapEl" class="dag-canvas-wrap">
    <div class="dag-toolbar">
      <div class="dag-title">
        <span class="dag-live" />
        <strong>DAG 拓扑</strong>
        <span class="dag-sub">{{ flowNodes.length }} 节点 · {{ flowEdges.length }} 连线</span>
      </div>
      <div class="dag-legend">
        <span><i class="dot source" />源表</span>
        <span><i class="dot transform" />转换</span>
        <span><i class="dot sink" />影子表</span>
        <span><i class="dot error" />错误表</span>
      </div>
      <el-button-group class="dag-controls">
        <el-button size="small" title="缩小" @click="zoomOut()">−</el-button>
        <el-button size="small" title="适应画布" @click="handleFit">适配</el-button>
        <el-button size="small" title="放大" @click="zoomIn()">＋</el-button>
      </el-button-group>
    </div>

    <div v-if="loading" class="dag-loading">
      <el-skeleton :rows="4" animated />
    </div>

    <el-empty
      v-else-if="!dag || flowNodes.length === 0"
      description="等待候选方案"
      :image-size="72"
    >
      <p class="dag-empty-hint">
        完成澄清并生成候选 EtlPlan 后，这里会渲染 Source → Join/Dedup → Shadow/Error Sink 拓扑。
      </p>
    </el-empty>

    <div v-else class="dag-flow">
      <VueFlow
        :id="FLOW_ID"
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
        @nodes-initialized="handleNodesInitialized"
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
  display: flex;
  flex-direction: column;
  min-width: 0;
}

.dag-toolbar {
  display: flex;
  align-items: center;
  gap: 16px;
  flex-wrap: wrap;
  padding: 10px 14px;
  border-bottom: 1px solid #eef2f7;
}

.dag-title {
  display: flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  color: var(--app-text-strong);
}

.dag-live {
  width: 7px;
  height: 7px;
  border-radius: 50%;
  background: #22c55e;
  box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.14);
}

.dag-sub {
  font-size: 11px;
  color: #94a3b8;
}

.dag-legend {
  display: flex;
  align-items: center;
  gap: 14px;
  flex-wrap: wrap;
  margin-left: auto;
  font-size: 11px;
  color: var(--app-text-muted);
}

.dag-legend span {
  display: inline-flex;
  align-items: center;
  gap: 5px;
}

.dag-legend .dot {
  width: 7px;
  height: 7px;
  border-radius: 50%;
}

.dot.source {
  background: #0ea5e9;
}

.dot.transform {
  background: #1d4ed8;
}

.dot.sink {
  background: #0f766e;
}

.dot.error {
  background: #ef4444;
}

.dag-loading {
  padding: 22px;
}

.dag-empty-hint {
  margin: 0;
  max-width: 46ch;
  font-size: 12px;
  line-height: 1.65;
  color: var(--app-text-muted);
}

.dag-flow {
  height: 340px;
  background:
    radial-gradient(circle at 1px 1px, #e8edf5 1px, transparent 0) 0 0 / 18px 18px,
    #fbfdff;
}

.etl-flow {
  height: 100%;
}

.etl-node {
  position: relative;
  display: flex;
  flex-direction: column;
  gap: 3px;
  width: 100%;
  padding: 10px 12px;
  border: 1px solid #dbe4ff;
  border-left: 3px solid #1d4ed8;
  border-radius: 10px;
  background: #ffffff;
  box-shadow: 0 6px 18px rgba(15, 23, 42, 0.08);
}

.etl-kind-source {
  border-left-color: #0ea5e9;
}

.etl-kind-sink {
  border-left-color: #0f766e;
}

.etl-kind-error_sink {
  border-left-color: #ef4444;
}

.etl-node-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
}

.etl-kind-badge {
  padding: 1px 7px;
  border-radius: 999px;
  background: #eff4ff;
  color: #1d4ed8;
  font-size: 9.5px;
  font-weight: 700;
  letter-spacing: 0.4px;
}

.etl-kind-source .etl-kind-badge {
  background: #f0f9ff;
  color: #0369a1;
}

.etl-kind-sink .etl-kind-badge {
  background: #effbf6;
  color: #0f766e;
}

.etl-kind-error_sink .etl-kind-badge {
  background: #fef2f2;
  color: #b91c1c;
}

.etl-node-glow {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: #cbd5e1;
}

.etl-node-title {
  font-size: 12.5px;
  font-weight: 650;
  color: var(--app-text-strong);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.etl-node-meta {
  font-size: 10.5px;
  color: var(--app-text-muted);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.etl-handle {
  width: 7px;
  height: 7px;
  border: 2px solid #fff;
  background: #1d4ed8;
}

@media (max-width: 760px) {
  .dag-legend {
    margin-left: 0;
  }

  .dag-flow {
    height: 300px;
  }
}
</style>
