<script setup lang="ts">
import { Clock, Coin, MagicStick, TrendCharts } from '@element-plus/icons-vue'

defineProps<{
  loading: boolean
  hasSummary: boolean
  datasourceTotal: number
  typeCount: number
  activeEnvironmentCount: number
  pipelineTotal: number
  metadataProfileTotal: number
  pendingApprovalTotal: number
  executionTotal: number
  successCount: number
  successRatePct: number
  successRateText: string
}>()
</script>

<template>
  <div v-if="loading && !hasSummary" class="metric-grid">
    <div v-for="index in 4" :key="index" class="metric-card">
      <el-skeleton :rows="2" animated />
    </div>
  </div>

  <section v-else-if="hasSummary" class="metric-grid">
    <article class="metric-card" style="--metric-accent: #1d4ed8; --metric-bg: #eff4ff">
      <div class="metric-card__top">
        <span class="metric-card__label">数据源连接数</span>
        <span class="metric-card__icon"><el-icon><Coin /></el-icon></span>
      </div>
      <strong class="metric-card__value">{{ datasourceTotal }}</strong>
      <span class="metric-card__hint">
        {{ typeCount }} 类 · {{ activeEnvironmentCount }} 套环境
      </span>
    </article>

    <article class="metric-card" style="--metric-accent: #0ea5e9; --metric-bg: #f0f9ff">
      <div class="metric-card__top">
        <span class="metric-card__label">Pipeline 数量</span>
        <span class="metric-card__icon"><el-icon><MagicStick /></el-icon></span>
      </div>
      <strong class="metric-card__value">{{ pipelineTotal }}</strong>
      <span class="metric-card__hint">{{ metadataProfileTotal }} 份脱敏元数据快照可用于 Schema 对齐</span>
    </article>

    <article class="metric-card" style="--metric-accent: #b45309; --metric-bg: #fffbeb">
      <div class="metric-card__top">
        <span class="metric-card__label">待审批门禁</span>
        <span class="metric-card__icon"><el-icon><Clock /></el-icon></span>
      </div>
      <strong class="metric-card__value">{{ pendingApprovalTotal }}</strong>
      <span class="metric-card__hint">待审批 / 部分通过发布审批单，禁止自批</span>
    </article>

    <article class="metric-card" style="--metric-accent: #16a34a; --metric-bg: #ecfdf5">
      <div class="metric-card__top">
        <span class="metric-card__label">运行成功率</span>
        <span class="metric-card__icon"><el-icon><TrendCharts /></el-icon></span>
      </div>
      <div class="success-row">
        <strong class="metric-card__value">{{ successRateText }}</strong>
        <el-progress
          type="circle"
          :percentage="successRatePct"
          :width="52"
          :stroke-width="6"
          :format="() => `${successCount}/${executionTotal}`"
        />
      </div>
      <span class="metric-card__hint">SUCCEEDED / 全部执行记录；硬中断与失败均计入分母</span>
    </article>
  </section>
</template>

<style scoped>
.success-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
</style>
