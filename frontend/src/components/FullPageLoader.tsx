import { Spinner } from './Spinner';

export function FullPageLoader({ label = 'Securing your session…' }: { label?: string }) {
  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <div className="flex flex-col items-center gap-4 text-center">
        <span className="grid size-12 place-items-center rounded-2xl bg-white text-brand-700 shadow-sm ring-1 ring-slate-200">
          <Spinner className="size-6" />
        </span>
        <p className="text-sm font-medium text-slate-600" aria-live="polite">
          {label}
        </p>
      </div>
    </div>
  );
}
