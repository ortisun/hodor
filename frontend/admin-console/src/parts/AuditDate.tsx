import { Button } from "@astryxdesign/core/Button";
import { Calendar, type ISODateString } from "@astryxdesign/core/Calendar";
import { DialogHeader } from "@astryxdesign/core/Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { CalendarDays } from "lucide-react";
import { useState } from "react";
import type { Messages } from "../messages";
import { Dialog } from "./Dialog";

interface DateProps {
  label: string;
  value: string;
  text: Messages;
  onChange: (value: string) => void;
}

/** Keep exact RFC 3339 input available alongside the calendar, including offsets and fractional seconds. */
export function AuditDate(props: DateProps) {
  const [open, setOpen] = useState(false);
  const { label, value, text, onChange } = props;
  return (
    <div className="console-date">
      <label>
        {label}
        <input
          value={value}
          onChange={(event) => onChange(event.target.value)}
          placeholder={text.dateTime}
          autoComplete="off"
          spellCheck={false}
        />
      </label>
      <button
        type="button"
        aria-label={`${text.selectDate} · ${label}`}
        aria-haspopup="dialog"
        onClick={() => setOpen(true)}
      >
        <CalendarDays size={17} />
      </button>
      {open ? <DateDialog {...props} close={() => setOpen(false)} /> : null}
    </div>
  );
}

function DateDialog({ label, value, text, onChange, close }: DateProps & { close: () => void }) {
  const parsed = Date.parse(value);
  const initial = Number.isFinite(parsed) ? new Date(parsed).toISOString() : null;
  const today = new Date().toISOString().slice(0, 10) as ISODateString;
  const [date, setDate] = useState((initial?.slice(0, 10) as ISODateString | undefined) ?? today);
  const [time, setTime] = useState(initial?.slice(11, 19) ?? "00:00:00");

  function choose(next: string) {
    onChange(next);
    close();
  }

  return (
    <Dialog onOpenChange={close} width={370}>
      <DialogHeader title={label} onOpenChange={close} />
      <div className="console-calendar">
        <Calendar value={date} onChange={setDate} />
        <label>
          {text.timeUtc}
          <input type="time" step={1} value={time} onChange={(event) => setTime(event.target.value)} />
        </label>
        <HStack gap={2} justify="end" wrap="wrap">
          <Button label={text.clearDate} variant="ghost" onClick={() => choose("")} />
          <Button label={text.cancel} onClick={close} />
          <Button
            label={text.applyDate}
            variant="primary"
            isDisabled={!time}
            onClick={() => choose(`${date}T${time.length === 5 ? time + ":00" : time}Z`)}
          />
        </HStack>
      </div>
    </Dialog>
  );
}
