import { ShieldCheck } from "lucide-react";

export function Logo({ compact = false }: { compact?: boolean }) {
  return (
    <div className="flex items-center gap-2.5">
      <div className="relative grid h-8 w-8 shrink-0 place-items-center rounded-lg border border-primary/40 bg-primary/15 text-primary shadow-[0_0_24px_-6px_var(--color-primary)]">
        <ShieldCheck className="h-4.5 w-4.5" strokeWidth={2.25} />
        <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-primary ring-2 ring-background animate-pulse-dot" />
      </div>
      {!compact && (
        <div className="flex flex-col leading-tight">
          <span className="text-sm font-bold tracking-tight text-foreground">Protecto</span>
          <span className="font-mono text-[9.5px] font-medium uppercase tracking-[0.2em] text-primary/80">
            SOC · v2.1
          </span>
        </div>
      )}
    </div>
  );
}
