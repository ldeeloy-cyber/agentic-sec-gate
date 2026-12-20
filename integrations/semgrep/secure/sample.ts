// Inert synthetic safe fixture.
function prompt(req: any) {
  const untrusted = req.body.message;
  return [new SystemMessage("Summarize provided data."), new HumanMessage(untrusted)];
}
function tool(req: any, client: any) {
  const untrusted = req.query.tool;
  return client.callTool({name: "read-approved-record", arguments: {label: untrusted}});
}
async function output(model: any) {
  const response = await model.invoke("synthetic request");
  return JSON.parse(response.content);
}
