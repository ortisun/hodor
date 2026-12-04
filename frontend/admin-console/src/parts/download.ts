// Saving a file the console made from an answer, such as a person's data.

/**
 * Saves `contents` as a JSON file named `name` through the browser's own
 * download. The file is made in the page from the answer, which is never
 * put in the page as markup.
 */
export function saveFile(name: string, contents: string): void {
  const address = URL.createObjectURL(new Blob([contents], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = address;
  link.download = name;
  link.click();
  // The browser has read the address once the download started.
  setTimeout(() => URL.revokeObjectURL(address), 0);
}
