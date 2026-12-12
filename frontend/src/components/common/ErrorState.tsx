export function ErrorState({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div
      className="rounded-xl border border-rose-400/20 bg-rose-400/5 p-4 text-sm text-rose-200"
      role="alert"
    >
      <p>{message}</p>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="mt-3 rounded-lg border border-rose-300/20 px-3 py-2 text-xs hover:bg-rose-300/10"
        >
          Try again
        </button>
      )}
    </div>
  );
}
