// ASCII only so PDF byte offsets are identical to JavaScript string indexes.
export function recoveryKeyLines(epoch, setId, key) {
  if (!Number.isSafeInteger(epoch) || epoch < 1 || !/^[a-f0-9]{16}$/.test(setId) ||
      !/^[a-f0-9]{64}$/.test(key)) throw new Error("Invalid recovery key document");
  return ["Passkey Vault Recovery Key", "Generation: " + epoch + "   Set ID: " + setId,
    key, "Secret: store separately from the encrypted backup."];
}
export function recoveryKeyPdf(epoch, setId, key) {
  const lines = recoveryKeyLines(epoch, setId, key);
  const stream = "BT /F1 11 Tf 45 765 Td 24 TL\n" +
    lines.map(line => "(" + line + ") Tj T*\n").join("") + "ET\n";
  const objects = [
    "<< /Type /Catalog /Pages 2 0 R >>",
    "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
    "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
    "<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>",
    "<< /Length " + stream.length + " >>\nstream\n" + stream + "endstream",
  ];
  let pdf = "%PDF-1.4\n";
  const offsets = objects.map((object, index) => {
    const offset = pdf.length;
    pdf += (index + 1) + " 0 obj\n" + object + "\nendobj\n";
    return offset;
  });
  const xref = pdf.length;
  return pdf + "xref\n0 6\n0000000000 65535 f \n" +
    offsets.map(offset => String(offset).padStart(10, "0") + " 00000 n \n").join("") +
    "trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n" + xref + "\n%%EOF\n";
}
