import { useId } from "react";

interface NativeFieldProps {
  label: string;
  hint?: string;
  /** What is wrong with what was given, if anything. */
  error?: string | null;
  name: string;
  required?: boolean;
  value: string;
  onChange: (value: string) => void;
}

interface ChoiceFieldProps extends NativeFieldProps {
  /** The choices, as values and the words shown for them. The first is the empty choice. */
  choices: { value: string; label: string }[];
}

interface InputFieldProps extends NativeFieldProps {
  type: "number" | "date";
  min?: number;
  max?: number;
}

/** The label, hint and error of a field, tied to its control by identifiers. */
function useParts(hint: string | undefined, error: string | null | undefined) {
  const id = useId();
  const hintId = `${id}-hint`;
  const errorId = `${id}-error`;
  const describedBy = [hint ? hintId : null, error ? errorId : null].filter((part) => part !== null).join(" ");
  return { id, hintId, errorId, describedBy: describedBy === "" ? undefined : describedBy };
}

function Notes({ hint, hintId, error, errorId }: { hint?: string; hintId: string; error?: string | null; errorId: string }) {
  return (
    <>
      {hint ? (
        <span id={hintId} className="auth-native-hint">
          {hint}
        </span>
      ) : null}
      {error ? (
        <span id={errorId} className="auth-native-error">
          {error}
        </span>
      ) : null}
    </>
  );
}

/** A labelled list to choose from, for the values a field takes. Its hint and its error are tied to it. */
export function ChoiceField({ label, hint, error, name, required, value, onChange, choices }: ChoiceFieldProps) {
  const parts = useParts(hint, error);
  return (
    <div className="auth-native-field">
      <label htmlFor={parts.id}>{label}</label>
      <select
        id={parts.id}
        name={name}
        value={value}
        aria-required={required ? true : undefined}
        aria-invalid={error ? true : undefined}
        aria-describedby={parts.describedBy}
        onChange={(event) => onChange(event.target.value)}
      >
        {choices.map((choice) => (
          <option key={choice.value} value={choice.value}>
            {choice.label}
          </option>
        ))}
      </select>
      <Notes hint={hint} hintId={parts.hintId} error={error} errorId={parts.errorId} />
    </div>
  );
}

/** A labelled number or date field, with the browser's own control. Its hint and its error are tied to it. */
export function InputField({ label, hint, error, name, required, value, onChange, type, min, max }: InputFieldProps) {
  const parts = useParts(hint, error);
  return (
    <div className="auth-native-field">
      <label htmlFor={parts.id}>{label}</label>
      <input
        id={parts.id}
        name={name}
        type={type}
        min={min}
        max={max}
        step={type === "number" ? 1 : undefined}
        inputMode={type === "number" ? "numeric" : undefined}
        value={value}
        aria-required={required ? true : undefined}
        aria-invalid={error ? true : undefined}
        aria-describedby={parts.describedBy}
        onChange={(event) => onChange(event.target.value)}
      />
      <Notes hint={hint} hintId={parts.hintId} error={error} errorId={parts.errorId} />
    </div>
  );
}
