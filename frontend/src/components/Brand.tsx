interface BrandProps {
  compact?: boolean;
  className?: string;
}

export function Brand({ compact = false, className = '' }: BrandProps) {
  return (
    <span className={`inline-flex items-center gap-2.5 ${className}`}>
      <span className="grid size-9 place-items-center rounded-xl bg-gradient-to-br from-brand-600 to-brand-800 text-white shadow-sm shadow-brand-900/20">
        <svg
          aria-hidden="true"
          viewBox="0 0 24 24"
          className="size-5"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <path d="M12 3 4.5 6v5.2c0 4.6 3.2 8.8 7.5 9.8 4.3-1 7.5-5.2 7.5-9.8V6L12 3Z" />
          <path d="m9.2 12.1 1.9 1.9 3.7-3.8" />
        </svg>
      </span>
      {!compact && (
        <span className="flex flex-col leading-none">
          <span className="text-base font-bold tracking-tight text-slate-900">SecureAuth</span>
          <span className="mt-1 text-[0.65rem] font-semibold uppercase tracking-[0.16em] text-slate-500">
            Authentication service
          </span>
        </span>
      )}
    </span>
  );
}
