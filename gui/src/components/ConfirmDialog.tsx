interface Props {
  title: string;
  message: string;
  confirmLabel?: string;
  onConfirm: () => void;
  onCancel: () => void;
}

export default function ConfirmDialog({ title, message, confirmLabel, onConfirm, onCancel }: Props) {
  return (
    <div
      className="fixed inset-0 bg-black/70 dialog-backdrop flex items-center justify-center z-50"
      onClick={(e) => { if (e.target === e.currentTarget) onCancel(); }}
    >
      <div className="bg-dragon-surface border border-dragon-border/50 rounded-xl w-80 p-5 shadow-2xl">
        <h3 className="text-sm font-medium text-dragon-text tracking-wide mb-3">
          {title}
        </h3>
        <p className="text-xs text-dragon-muted mb-5 leading-relaxed">
          {message}
        </p>
        <div className="flex justify-end gap-2">
          <button
            onClick={onCancel}
            className="px-4 py-1.5 text-xs text-dragon-dim hover:text-dragon-muted border border-dragon-border/30 rounded-lg transition"
          >
            Cancel
          </button>
          <button
            onClick={onConfirm}
            className="btn-glow px-4 py-1.5 text-xs bg-dragon-red/10 text-dragon-red border border-dragon-red/15 rounded-lg hover:bg-dragon-red/18 transition font-medium"
          >
            {confirmLabel || "Confirm"}
          </button>
        </div>
      </div>
    </div>
  );
}