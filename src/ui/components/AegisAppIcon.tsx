interface AegisAppIconProps {
  className?: string;
}

export function AegisAppIcon({ className = 'w-7 h-7 rounded-lg' }: AegisAppIconProps) {
  return (
    <div
      className={`overflow-hidden shrink-0 bg-[#11181e] border border-[var(--border-subtle)] flex items-center justify-center ${className}`}
    >
      <img
        src="/medusa_24X24.svg"
        alt="Aegis PQC"
        className="w-full h-full object-cover block select-none"
        draggable={false}
      />
    </div>
  );
}
