export function LoadingState({
  label = "Loading...",
  fullScreen = false,
}: {
  label?: string;
  fullScreen?: boolean;
}) {
  return (
    <div
      className={`flex items-center justify-center gap-3 text-sm text-cyber-muted ${fullScreen ? "min-h-screen bg-cyber-canvas" : "py-10"}`}
      role="status"
      aria-live="polite"
    >
      <span className="size-4 animate-spin rounded-full border-2 border-cyber-cyan/30 border-t-cyber-cyan" />
      {label}
    </div>
  );
}
