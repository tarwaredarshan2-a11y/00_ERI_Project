import React from "react";

export const Card: React.FC<{
  children: React.ReactNode;
  className?: string;
  style?: React.CSSProperties;
}> = ({ children, className = "", style }) => (
  <div
    style={style}
    className={`eri-card-surface border border-eri-border rounded-[10px] p-5 ${className}`}
  >
    {children}
  </div>
);
