import { useEffect, useRef, useState } from "react";
import { Check, ChevronDown } from "lucide-react";
import { useScrollLock } from "../hooks/useScrollLock";

export interface AnimatedSelectOption {
  value: string;
  label: string;
  meta?: string;
}

interface AnimatedSelectProps {
  value: string;
  onChange: (value: string) => void;
  options: AnimatedSelectOption[];
  placeholder?: string;
  disabled?: boolean;
  ariaLabel?: string;
}

export function AnimatedSelect({
  value,
  onChange,
  options,
  placeholder = "Select an option...",
  disabled = false,
  ariaLabel,
}: AnimatedSelectProps) {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useScrollLock(open);

  const selected = options.find((o) => o.value === value);

  useEffect(() => {
    if (!open) return;
    const handleOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const handleEsc = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    document.addEventListener("mousedown", handleOutside);
    window.addEventListener("keydown", handleEsc);
    return () => {
      document.removeEventListener("mousedown", handleOutside);
      window.removeEventListener("keydown", handleEsc);
    };
  }, [open]);

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        aria-haspopup="listbox"
        aria-expanded={open}
        aria-label={ariaLabel}
        disabled={disabled}
        onClick={() => setOpen((prev) => !prev)}
        className="flex w-full items-center justify-between gap-2 rounded-lg border border-slate-300 border-b-2 border-b-slate-400/80 bg-gradient-to-b from-white to-slate-50 px-3 py-2 text-left text-xs font-medium text-slate-900 shadow-sm transition-all hover:border-slate-400 focus:outline-none focus:ring-2 focus:ring-slate-300 disabled:opacity-50"
      >
        <span className="truncate">{selected ? selected.label : placeholder}</span>
        <ChevronDown
          className={`h-4 w-4 shrink-0 text-slate-500 transition-transform duration-200 ${open ? "rotate-180" : ""}`}
        />
      </button>

      {open && (
        <ul
          role="listbox"
          className="animate-dropdown-in overscroll-contain absolute z-40 mt-1.5 max-h-60 w-full overflow-y-auto rounded-xl border border-slate-300 bg-white p-1.5 shadow-elevated"
        >
          {options.length === 0 ? (
            <li className="px-3 py-2 text-xs text-slate-500">{placeholder}</li>
          ) : (
            options.map((opt) => {
              const isSelected = opt.value === value;
              return (
                <li key={opt.value} role="option" aria-selected={isSelected}>
                  <button
                    type="button"
                    onClick={() => {
                      onChange(opt.value);
                      setOpen(false);
                    }}
                    className={`flex w-full items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left text-xs transition ${
                      isSelected
                        ? "bg-slate-200/80 font-semibold text-slate-950"
                        : "text-slate-700 hover:bg-slate-100 hover:text-slate-950"
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="truncate">{opt.label}</div>
                      {opt.meta && <div className="truncate text-[10px] text-slate-500">{opt.meta}</div>}
                    </div>
                    {isSelected && <Check className="h-3.5 w-3.5 shrink-0 text-slate-700" />}
                  </button>
                </li>
              );
            })
          )}
        </ul>
      )}
    </div>
  );
}
