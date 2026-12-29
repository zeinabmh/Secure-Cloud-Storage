"use client";

import { useLayoutEffect, useState } from "react";

type PasswordInputProps = {
  id: string;
  name: string;
  autoComplete: "current-password" | "new-password";
  value: string;
  onChange: (value: string) => void;
  minLength?: number;
  className?: string;
};

/** Password field with a Show/Hide toggle inside it, as in the design. */
export default function PasswordInput({
  id,
  name,
  autoComplete,
  value,
  onChange,
  minLength,
  className = "",
}: PasswordInputProps) {
  const [visible, setVisible] = useState(false);

  // Hidden pages keep their state, so "Show" would still be on for the next visit.
  useLayoutEffect(() => {
    return () => setVisible(false);
  }, []);

  return (
    <div className="relative">
      <input
        id={id}
        name={name}
        type={visible ? "text" : "password"}
        autoComplete={autoComplete}
        required
        minLength={minLength}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        className={`${className} pr-20`}
      />
      <button
        type="button"
        onClick={() => setVisible((v) => !v)}
        aria-label={visible ? "Hide password" : "Show password"}
        aria-pressed={visible}
        className="absolute right-4 top-1/2 -translate-y-1/2 text-sm font-bold text-[#E07BFF] hover:underline"
      >
        {visible ? "Hide" : "Show"}
      </button>
    </div>
  );
}