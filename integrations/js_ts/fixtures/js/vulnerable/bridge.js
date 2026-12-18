import { deliver as send } from "./sink";
export function identity(x) { return x; }
export function forward(text, output, client) {
  const alias = identity(text);
  return send(alias, output, client);
}
