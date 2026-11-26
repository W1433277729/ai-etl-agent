<script setup lang="ts">
import * as echarts from 'echarts'
import type { ECharts, EChartsOption } from 'echarts'
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'

export interface DistributionEntry {
  key: string
  label: string
  value: number
  color?: string
}

const props = defineProps<{
  datasourceTotal: number
  executionTotal: number
  successRateText: string
  typeEntries: DistributionEntry[]
  environmentEntries: DistributionEntry[]
  statusEntries: DistributionEntry[]
}>()

const PALETTE = [
  '#1d4ed8',
  '#0ea5e9',
  '#0f766e',
  '#f59e0b',
  '#ec4899',
  '#8b5cf6',
  '#22c55e',
  '#ef4444',
  '#64748b',
]

const typeChartEl = ref<HTMLDivElement | null>(null)
const environmentChartEl = ref<HTMLDivElement | null>(null)
const statusChartEl = ref<HTMLDivElement | null>(null)

let typeChart: ECharts | null = null
let environmentChart: ECharts | null = null
let statusChart: ECharts | null = null
let resizeObserver: ResizeObserver | null = null

function initCharts(): void {
  if (typeChartEl.value && !typeChart) {
    typeChart = echarts.init(typeChartEl.value, undefined, { renderer: 'canvas' })
  }
  if (environmentChartEl.value && !environmentChart) {
    environmentChart = echarts.init(environmentChartEl.value, undefined, { renderer: 'canvas' })
  }
  if (statusChartEl.value && !statusChart) {
    statusChart = echarts.init(statusChartEl.value, undefined, { renderer: 'canvas' })
  }

  if (resizeObserver) {
    resizeObserver.disconnect()
  }
  if (typeof ResizeObserver === 'undefined') {
    return
  }
  resizeObserver = new ResizeObserver(() => {
    typeChart?.resize()
    environmentChart?.resize()
    statusChart?.resize()
  })
  for (const element of [typeChartEl.value, environmentChartEl.value, statusChartEl.value]) {
    if (element) {
      resizeObserver.observe(element)
    }
  }
}

function renderTypeChart(): void {
  if (!typeChart) return
  const entries = props.typeEntries
  const hasData = entries.length > 0

  const option: EChartsOption = {
    tooltip: {
      trigger: 'item',
      backgroundColor: 'rgba(15, 23, 42, 0.92)',
      borderWidth: 0,
      padding: [7, 10],
      textStyle: { color: '#f8fafc', fontSize: 12 },
      formatter: hasData ? '{b}<br/>{c} 个数据源 · {d}%' : '',
    },
    legend: {
      show: hasData,
      bottom: 0,
      left: 'center',
      icon: 'circle',
      itemWidth: 8,
      itemHeight: 8,
      itemGap: 14,
      textStyle: { color: '#64748b', fontSize: 11 },
    },
    series: [
      hasData
        ? {
            type: 'pie',
            radius: ['48%', '70%'],
            center: ['50%', '42%'],
            padAngle: 2,
            avoidLabelOverlap: true,
            itemStyle: {
              borderRadius: 5,
              borderColor: '#ffffff',
              borderWidth: 2,
            },
            label: { show: false },
            emphasis: {
              scale: true,
              scaleSize: 6,
              label: {
                show: true,
                position: 'center',
                formatter: '{b}\n{d}%',
                fontSize: 12,
                fontWeight: 700,
                color: '#1e293b',
                lineHeight: 18,
              },
            },
            data: entries.map((entry, index) => ({
              name: entry.label,
              value: entry.value,
              itemStyle: { color: PALETTE[index % PALETTE.length] },
            })),
          }
        : {
            type: 'pie',
            radius: ['48%', '70%'],
            center: ['50%', '42%'],
            silent: true,
            label: {
              show: true,
              position: 'center',
              formatter: '暂无数据',
              color: '#94a3b8',
              fontSize: 12,
            },
            data: [{ value: 1, itemStyle: { color: '#eef2f7' } }],
          },
    ],
  }
  typeChart.setOption(option, true)
}

function renderEnvironmentChart(): void {
  if (!environmentChart) return
  const entries = props.environmentEntries
  const option: EChartsOption = {
    grid: { left: 6, right: 12, top: 30, bottom: 4, containLabel: true },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: 'rgba(15, 23, 42, 0.92)',
      borderWidth: 0,
      padding: [7, 10],
      textStyle: { color: '#f8fafc', fontSize: 12 },
      formatter: '{b}<br/>{c} 个数据源',
    },
    xAxis: {
      type: 'category',
      data: entries.map((entry) => entry.label),
      axisLine: { lineStyle: { color: '#e2e8f0' } },
      axisTick: { show: false },
      axisLabel: { color: '#64748b', fontSize: 11 },
    },
    yAxis: {
      type: 'value',
      minInterval: 1,
      splitLine: { lineStyle: { color: '#eef2f7' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 },
    },
    series: [
      {
        type: 'bar',
        barWidth: 30,
        itemStyle: { borderRadius: [6, 6, 0, 0] },
        label: {
          show: true,
          position: 'top',
          color: '#475569',
          fontSize: 11,
          fontWeight: 600,
        },
        data: entries.map((entry) => ({
          value: entry.value,
          itemStyle: { color: entry.color ?? '#94a3b8' },
        })),
      },
    ],
  }
  environmentChart.setOption(option, true)
}

function renderStatusChart(): void {
  if (!statusChart) return
  const entries = props.statusEntries
  const hasData = entries.length > 0
  const option: EChartsOption = {
    grid: { left: 6, right: 44, top: 8, bottom: 6, containLabel: true },
    tooltip: {
      trigger: 'axis',
      axisPointer: { type: 'shadow' },
      backgroundColor: 'rgba(15, 23, 42, 0.92)',
      borderWidth: 0,
      padding: [7, 10],
      textStyle: { color: '#f8fafc', fontSize: 12 },
      formatter: '{b}<br/>{c} 次运行',
    },
    xAxis: {
      type: 'value',
      minInterval: 1,
      splitLine: { lineStyle: { color: '#eef2f7' } },
      axisLabel: { color: '#94a3b8', fontSize: 11 },
    },
    yAxis: {
      type: 'category',
      data: hasData ? entries.map((entry) => entry.label).reverse() : ['暂无运行记录'],
      axisLine: { show: false },
      axisTick: { show: false },
      axisLabel: { color: '#475569', fontSize: 11 },
    },
    series: [
      {
        type: 'bar',
        barWidth: 16,
        itemStyle: { borderRadius: [0, 5, 5, 0] },
        label: {
          show: hasData,
          position: 'right',
          color: '#475569',
          fontSize: 11,
          fontWeight: 600,
        },
        data: hasData
          ? entries
              .map((entry) => ({
                value: entry.value,
                itemStyle: { color: entry.color ?? '#94a3b8' },
              }))
              .reverse()
          : [{ value: 0, itemStyle: { color: '#eef2f7' } }],
      },
    ],
  }
  statusChart.setOption(option, true)
}

function renderCharts(): void {
  renderTypeChart()
  renderEnvironmentChart()
  renderStatusChart()
}

watch(
  () => [props.typeEntries, props.environmentEntries, props.statusEntries],
  async () => {
    await nextTick()
    initCharts()
    renderCharts()
  },
  { deep: true },
)

onMounted(async () => {
  await nextTick()
  initCharts()
  renderCharts()
})

onBeforeUnmount(() => {
  resizeObserver?.disconnect()
  typeChart?.dispose()
  environmentChart?.dispose()
  statusChart?.dispose()
  typeChart = null
  environmentChart = null
  statusChart = null
})
</script>

<template>
  <section>
    <div class="section-head">
      <div>
        <h2>核心资源分布</h2>
        <p>数据源类型、部署环境与执行状态均由同一个聚合接口返回</p>
      </div>
      <el-tag size="small" effect="plain" round>ECharts · 实时聚合</el-tag>
    </div>

    <div class="chart-grid">
      <el-card shadow="never" class="chart-card">
        <template #header>
          <div class="chart-card__head">
            <div>
              <h3>数据源类型分布</h3>
              <p>异构接入类型占比</p>
            </div>
            <strong class="chart-card__value">{{ datasourceTotal }}</strong>
          </div>
        </template>
        <div ref="typeChartEl" class="chart-canvas" role="img" aria-label="数据源类型分布饼图" />
      </el-card>

      <el-card shadow="never" class="chart-card">
        <template #header>
          <div class="chart-card__head">
            <div>
              <h3>部署环境分布</h3>
              <p>DEV / STAGING / PROD</p>
            </div>
            <el-tag size="small" effect="plain" round>Environment</el-tag>
          </div>
        </template>
        <div
          ref="environmentChartEl"
          class="chart-canvas"
          role="img"
          aria-label="数据源部署环境柱状图"
        />
      </el-card>

      <el-card shadow="never" class="chart-card">
        <template #header>
          <div class="chart-card__head">
            <div>
              <h3>执行状态分布</h3>
              <p>{{ executionTotal }} 次物理运行</p>
            </div>
            <el-tag size="small" type="success" effect="plain" round>{{ successRateText }}</el-tag>
          </div>
        </template>
        <div ref="statusChartEl" class="chart-canvas" role="img" aria-label="执行状态分布条形图" />
      </el-card>
    </div>
  </section>
</template>

<style scoped>
.chart-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 12px;
}

.chart-card :deep(.el-card__body) {
  padding: 12px 14px 10px;
}

.chart-card :deep(.el-card__header) {
  padding: 13px 16px;
}

.chart-card__head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
}

.chart-card__head h3 {
  margin: 0;
  font-size: 13.5px;
  font-weight: 650;
  color: var(--app-text-strong);
}

.chart-card__head p {
  margin: 2px 0 0;
  font-size: 11.5px;
  color: var(--app-text-muted);
}

.chart-card__value {
  font-size: 22px;
  font-weight: 700;
  line-height: 1;
  color: var(--app-text-strong);
  font-variant-numeric: tabular-nums;
}

.chart-canvas {
  height: 224px;
}

@media (max-width: 1400px) {
  .chart-grid {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .chart-card:last-child {
    grid-column: span 2;
  }
}

@media (max-width: 760px) {
  .chart-grid {
    grid-template-columns: 1fr;
  }

  .chart-card:last-child {
    grid-column: span 1;
  }
}
</style>
