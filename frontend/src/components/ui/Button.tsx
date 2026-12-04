import React from "react";

type Variant = "primary" | "secondary" | "danger" | "ghost";

const VARIANT_CLASSES: Record<Variant, string> = {
  primary:
    "bg-eri-blue hover:bg-eri-blue-hover text-white h-[40px] px-4 rounded-[6px]",
  secondary:
    "bg-[#1E293B] hover:bg-[#29364A] text-[#CBD5E1] border border-eri-border h-[40px] px-4 rounded-[6px]",
  danger: "bg-[#DC2626] hover:bg-[#B91C1C] text-white h-[40px] px-4 rounded-[6px]",
  ghost:
    "bg-transparent hover:bg-eri-card-hover text-eri-secondary h-[36px] px-3 rounded-[6px]",
};

export const Button: React.FC<
  React.ButtonHTMLAttributes<HTMLButtonElement> & { variant?: Variant }
> = ({ variant = "primary", className = "", disabled, children, ...rest }) => (
  <button
    disabled={disabled}
    className={`inline-flex items-center justify-center gap-2 text-[14px] font-semibold transition-colors focus:outline-none focus:ring-2 focus:ring-eri-blue disabled:bg-[#334155] disabled:text-[#64748B] disabled:cursor-not-allowed ${VARIANT_CLASSES[variant]} ${className}`}
    {...rest}
  >
    {children}
  </button>
);
