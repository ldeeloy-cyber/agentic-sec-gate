// Static synthetic fixture, not executed.
import { forward } from "./bridge";
export function handle(req, model, client) {
  const input = req.body.message;
  const response = model.invoke("synthetic");
  forward(input, response.content, client);
}
