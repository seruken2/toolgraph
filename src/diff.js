export function findLineRange(rawText, needle, fallbackLine = 1) {
  if (!rawText || !needle) return { lineStart: fallbackLine, lineEnd: fallbackLine };
  const lines = rawText.split("\n");
  const idx = lines.findIndex((line) => line.includes(needle));
  if (idx === -1) return { lineStart: fallbackLine, lineEnd: fallbackLine };
  return { lineStart: idx + 1, lineEnd: idx + 1 };
}

export function computeLineDiff(beforeText, afterText) {
  const a = (beforeText || "").split("\n");
  const b = (afterText || "").split("\n");
  const n = a.length;
  const m = b.length;
  if (n * m > 250000) {
    return b.map((line, i) => ({ type: "add", lineNew: i + 1, text: line }));
  }

  const dp = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
      else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
    }
  }

  const diff = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      diff.push({ type: "ctx", lineOld: i + 1, lineNew: j + 1, text: a[i] });
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      diff.push({ type: "del", lineOld: i + 1, text: a[i] });
      i++;
    } else {
      diff.push({ type: "add", lineNew: j + 1, text: b[j] });
      j++;
    }
  }
  while (i < n) diff.push({ type: "del", lineOld: i + 1, text: a[i++] });
  while (j < m) diff.push({ type: "add", lineNew: j + 1, text: b[j++] });
  return diff;
}
