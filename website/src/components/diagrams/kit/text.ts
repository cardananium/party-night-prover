// Text measured the way the drawings set it: average glyph widths per style, used to wrap
// labels into lines that fit a card before anything is rendered (so the server render and
// the browser agree, and nothing has to be measured after load).

export const STYLE = {
  kicker: { size: 9.5, width: 6.3, line: 12 },
  title: { size: 13.5, width: 7.4, line: 17 },
  subtitle: { size: 11.5, width: 6.05, line: 14.5 },
  label: { size: 11, width: 5.9, line: 13.5 },
} as const;

/** Breaks text into lines of at most `chars` characters at spaces; two lines are balanced. */
export function wrap(text: string, chars: number): string[] {
  const words = text.split(/\s+/).filter(Boolean);
  const lines: string[] = [];
  for (const word of words) {
    const last = lines[lines.length - 1];
    if (last !== undefined && last.length + 1 + word.length <= chars) lines[lines.length - 1] = `${last} ${word}`;
    else lines.push(word);
  }
  if (lines.length !== 2) return lines;
  let best = lines;
  for (let i = 1; i < words.length; i++) {
    const split = [words.slice(0, i).join(" "), words.slice(i).join(" ")];
    const longest = Math.max(split[0].length, split[1].length);
    if (longest <= chars && longest <= Math.max(best[0].length, best[1].length)) best = split;
  }
  return best;
}

/** The characters of a style that fit a width. */
export function charsFor(width: number, style: keyof typeof STYLE): number {
  return Math.max(6, Math.floor(width / STYLE[style].width));
}

/** The width a line of a style takes. */
export function widthOf(text: string, style: keyof typeof STYLE): number {
  return text.length * STYLE[style].width;
}

/** "Title: subtitle", or the first `words` words as the title. */
export function splitTitle(label: string, words?: number): { title: string; subtitle?: string } {
  if (words !== undefined) {
    const all = label.split(/\s+/);
    return all.length > words ? { title: all.slice(0, words).join(" "), subtitle: all.slice(words).join(" ") } : { title: label };
  }
  const i = label.indexOf(": ");
  return i < 0 ? { title: label } : { title: label.slice(0, i), subtitle: label.slice(i + 2) };
}
