// Saving a file the console made from an answer, such as a person's data
// or a run of the audit log.

/**
 * Hands a text to the browser as a file to save, with the name and type
 * given. The file is made in the page from the answer, which is never put
 * in the page as markup. A browser without `URL.createObjectURL`, such as
 * the one the tests run in, saves nothing; the caller says what was
 * exported either way.
 */
export function download(contents: string, fileName: string, type: string): void {
  if (typeof URL.createObjectURL !== "function") {
    return;
  }
  const address = URL.createObjectURL(new Blob([contents], { type }));
  const link = document.createElement("a");
  link.href = address;
  link.download = fileName;
  link.rel = "noopener";
  document.body.append(link);
  link.click();
  link.remove();
  // The browser has read the address once the download started.
  setTimeout(() => URL.revokeObjectURL(address), 0);
}

/** Saves `contents` as a JSON file named `name`. */
export function saveFile(name: string, contents: string): void {
  download(contents, name, "application/json");
}
