// Inert synthetic scanner fixture. Never executed.
function prompt(req) {
  const untrusted = req.body.message;
  const forwarded = untrusted;
  return new SystemMessage(forwarded);
}
function tool(req, client) {
  const selected = req.query.tool;
  const alias = selected;
  return client.callTool({name: alias, arguments: {}});
}
async function output(model) {
  const response = await model.invoke("synthetic request");
  const value = response.content;
  return eval(value);
}
