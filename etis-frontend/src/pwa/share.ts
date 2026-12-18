/**
 * "Share → ETIS" (docs/design/pwa-v1.md): the installed console is a Web Share Target.
 * A phone's share sheet opens /scan?title=…&text=…&url=… ; this reads those values into the
 * scan form only. Nothing is submitted, fetched or stored until the user presses Analyze,
 * and the values are removed from the address bar and history right away.
 */
export interface SharedInput { url: string; text: string }

const MAX_URL = 2048;
const MAX_TEXT = 5000;

export function readShared(search: string): SharedInput | null {
  const params = new URLSearchParams(search);
  if (!params.has('url') && !params.has('text') && !params.has('title')) return null;
  const clean = (value: string | null) => (value ?? '').split(String.fromCharCode(0)).join('').trim();
  const url = clean(params.get('url'));
  const title = clean(params.get('title'));
  const text = clean(params.get('text'));
  const message = [title, text].filter((part, index, all) => part && all.indexOf(part) === index).join('\n');
  const result = { url: url.slice(0, MAX_URL), text: message.slice(0, MAX_TEXT) };
  return result.url || result.text ? result : null;
}
