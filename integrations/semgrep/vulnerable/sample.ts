// Inert synthetic scanner fixture. Never executed.
function prompt(req: any) {
  const untrusted: string = req.query.message;
  const forwarded = untrusted;
  return new SystemMessage(forwarded);
}
function tool(req: any, client: any) {
  const selected: string = req.body.tool;
  const alias = selected;
  return client.callTool({name: alias, arguments: {}});
}
async function output(model: any) {
  const response = await model.invoke("synthetic request");
  const value = response.content;
  return new Function(value);
}
