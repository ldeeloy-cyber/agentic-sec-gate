import { deliver as send } from "./sink";
export function identity(x: any) { return x; }
export function forward(text: any, output: any, client: any) {
  const alias = identity(text);
  return send(alias, output, client);
}
