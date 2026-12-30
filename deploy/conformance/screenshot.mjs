// The suite limits an image upload to 500 KB. Count the entire data URL,
// including base64 expansion. Keep the full page at its original dimensions.
export async function screenshot(page) {
  for (const quality of [90, 75, 55]) {
    const bytes = await page.screenshot({ fullPage: true, type: "jpeg", quality });
    const data = `data:image/jpeg;base64,${bytes.toString("base64")}`;
    if (Buffer.byteLength(data) <= 500_000) return data;
  }
  throw new Error("Full-page screenshot exceeds the suite's 500 KB upload limit");
}
