import { Typeahead } from "@astryxdesign/core/Typeahead";
import { useMemo } from "react";
import { isIdentifier } from "../address";
import type { Client, Found } from "../client";
import type { Messages } from "../messages";

/** What a person chose: an identifier, and the name it was chosen by. */
export interface Chosen {
  id: string;
  label: string;
}

interface ChooseByNameProps {
  /** Whom it searches: the tenant's users or its groups. */
  kind: "user" | "group";
  client: Client;
  label: string;
  description?: string;
  value: Chosen | null;
  onChange: (chosen: Chosen | null) => void;
  text: Messages;
}

/** The words a person is shown by: their name, and their address when it is not the name. */
function labelOf(found: Found): string {
  return found.detail === null ? found.name : `${found.name} (${found.detail})`;
}

/**
 * A field that chooses a user or a group by name: from two characters it
 * asks the interface's search, `GET /users?search=…&limit=10` or
 * `GET /groups?search=…&limit=10`, a moment after the last key, and keeps
 * the identifier of the one chosen. An identifier pasted whole is offered
 * as it is, so that a person who cannot read users still names one. See
 * docs/architecture/admin-console.md, "Choosing by name", and Decision 0120.
 */
export function ChooseByName({ kind, client, label, description, value, onChange, text }: ChooseByNameProps) {
  const source = useMemo(
    () => ({
      async search(query: string): Promise<Chosen[]> {
        const typed = query.trim();
        if (isIdentifier(typed)) {
          return [{ id: typed.toLowerCase(), label: typed.toLowerCase() }];
        }
        const found = kind === "user" ? await client.searchUsers(typed) : await client.searchGroups(typed);
        return found.map((one) => ({ id: one.id, label: labelOf(one) }));
      },
      bootstrap: () => [],
    }),
    [client, kind],
  );
  return (
    <Typeahead<Chosen>
      label={label}
      description={description ?? (kind === "user" ? text.chooseUserHint : text.chooseGroupHint)}
      searchSource={source}
      value={value}
      onChange={onChange}
      minQueryLength={2}
      debounceMs={250}
      emptySearchText={text.chooseNothingFound}
      width="100%"
    />
  );
}
