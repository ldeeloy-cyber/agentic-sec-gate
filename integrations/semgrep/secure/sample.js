// Inert synthetic safe fixture.
function prompt(req) {
  const untrusted = req.body.message;
  return [new SystemMessage("Summarize provided data."), new HumanMessage(untrusted)];
}
function tool(req, client) {
  const untrusted = req.query.tool;
  return client.callTool({name: "read-approved-record", arguments: {label: untrusted}});
}
async function output(model) {
  const response = await model.invoke("synthetic request");
  return JSON.parse(response.content);
}
