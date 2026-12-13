import { useState } from 'react';
import { copyText } from '../lib/clipboard';
import { Alert } from './Alert';
import { Button } from './Button';

interface RecoveryCodesProps {
  codes: string[];
  onDone: () => void;
  doneLabel?: string;
  title?: string;
}

export function RecoveryCodes({
  codes,
  onDone,
  doneLabel = 'Continue',
  title = 'Save your recovery codes',
}: RecoveryCodesProps) {
  const [copied, setCopied] = useState(false);
  const [confirmed, setConfirmed] = useState(false);

  async function handleCopy() {
    const success = await copyText(codes.join('\n'));
    setCopied(success);
  }

  return (
    <div className="space-y-4">
      <Alert variant="warning" title={title}>
        These codes are shown once and are the only way to sign in if you lose your
        authenticator. Store them somewhere private. Each code can be used one time.
      </Alert>

      <div className="rounded-xl border border-slate-200 bg-slate-50 p-4">
        <ul
          aria-label="Recovery codes"
          className="grid grid-cols-1 gap-2 font-mono text-sm text-slate-900 sm:grid-cols-2"
        >
          {codes.map((code) => (
            <li key={code} className="rounded-lg border border-slate-200 bg-white px-3 py-2 tracking-wide">
              {code}
            </li>
          ))}
        </ul>
        <div className="mt-3 flex flex-wrap items-center gap-3">
          <Button variant="secondary" size="sm" onClick={handleCopy}>
            {copied ? 'Copied to clipboard' : 'Copy all codes'}
          </Button>
          <span className="text-xs text-slate-500" aria-live="polite">
            {copied ? 'Keep the clipboard cleared after saving.' : 'Never share these codes.'}
          </span>
        </div>
      </div>

      <label className="flex items-start gap-3 rounded-xl border border-slate-200 bg-white px-3.5 py-3 text-sm text-slate-700">
        <input
          type="checkbox"
          checked={confirmed}
          onChange={(event) => setConfirmed(event.target.checked)}
          className="mt-0.5 size-4 rounded border-slate-300 text-brand-600 focus:ring-brand-500"
        />
        <span>I have saved these recovery codes in a safe place.</span>
      </label>

      <Button onClick={onDone} disabled={!confirmed} className="w-full sm:w-auto">
        {doneLabel}
      </Button>
    </div>
  );
}
