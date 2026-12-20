// Static synthetic fixture, not executed.
import { forward } from "./bridge";
export function handle(req: any, model: any, client: any) {
  const input = req.body.message;
  const response = model.invoke("synthetic");
  forward(input, response.content, client);
}
