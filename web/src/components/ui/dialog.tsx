import * as Dialog from '@radix-ui/react-dialog'
import { X } from 'lucide-react'
import type { ReactNode } from 'react'

export function Modal({
  open, onOpenChange, onCloseAutoFocus, closeDisabled, title, description, children,
}: {
  open: boolean; onOpenChange: (open: boolean) => void; title: string; description: string; children: ReactNode
  onCloseAutoFocus?: (event: Event) => void
  closeDisabled?: boolean
}) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="dialog-overlay" />
        <Dialog.Content className="dialog-content" onCloseAutoFocus={onCloseAutoFocus}>
          <Dialog.Title className="dialog-title">{title}</Dialog.Title>
          <Dialog.Description className="dialog-description">{description}</Dialog.Description>
          <Dialog.Close asChild>
            <button type="button" className="dialog-close" aria-label="Close dialog" disabled={closeDisabled}><X size={18} /></button>
          </Dialog.Close>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
