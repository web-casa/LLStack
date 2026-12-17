export function BrandMark({ compact = false }: { compact?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2 select-none">
      <svg
        xmlns="http://www.w3.org/2000/svg"
        viewBox="0 0 64 64"
        width={compact ? 20 : 22}
        height={compact ? 20 : 22}
        aria-hidden="true"
        className="shrink-0"
      >
        <path d="M15.5 11h10L19 44h13.5l-2.2 10H6.5L15.5 11Z" fill="#059669" />
        <path d="M35.5 11h10L39 44h16.5l-2.2 10H26.5l9-43Z" fill="#10B981" />
      </svg>
      <span className="font-bold tracking-tight text-fd-foreground text-[15px]">
        LLStack
      </span>
      {!compact && (
        <span className="rounded-md border border-fd-border bg-fd-secondary px-1.5 py-0.5 font-mono text-[10px] font-semibold text-fd-muted-foreground">
          v2.0
        </span>
      )}
    </span>
  );
}
