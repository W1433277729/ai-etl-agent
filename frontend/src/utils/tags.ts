export type TagType = 'primary' | 'success' | 'info' | 'warning' | 'danger'

/**
 * 将旧版 badge-* 语义映射为 Element Plus tag 类型。
 * 页面脚本仍保留后端状态字典，模板统一通过该函数渲染标签颜色。
 */
export function tagType(badge: string | null | undefined): TagType {
  switch (badge) {
    case 'badge-green':
      return 'success'
    case 'badge-amber':
      return 'warning'
    case 'badge-red':
      return 'danger'
    case 'badge-brand':
      return 'primary'
    case 'badge-cyan':
    case 'badge-teal':
    case 'badge-violet':
    case 'badge-slate':
    case 'badge-outline':
    default:
      return 'info'
  }
}
