import type { VNodeChild } from 'vue'
import { useDialog } from 'naive-ui'

type DialogApi = ReturnType<typeof useDialog>

export interface ConfirmOptions {
  title?: string
  content: string | (() => VNodeChild)
  positiveText?: string
  negativeText?: string
  type?: 'warning' | 'error' | 'info' | 'success'
}

export function confirmWithDialog(dialog: DialogApi, opts: ConfirmOptions): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false
    const done = (ok: boolean) => {
      if (settled) return
      settled = true
      resolve(ok)
    }
    const creator =
      opts.type === 'error'
        ? dialog.error
        : opts.type === 'info'
          ? dialog.info
          : opts.type === 'success'
            ? dialog.success
            : dialog.warning
    creator({
      title: opts.title || '操作确认',
      content: opts.content,
      positiveText: opts.positiveText || '确认',
      negativeText: opts.negativeText || '取消',
      autoFocus: false,
      onPositiveClick: () => done(true),
      onNegativeClick: () => done(false),
      onClose: () => done(false),
      onMaskClick: () => done(false)
    })
  })
}

export function useConfirm() {
  const dialog = useDialog()
  return (opts: string | ConfirmOptions) =>
    confirmWithDialog(dialog, typeof opts === 'string' ? { content: opts } : opts)
}
