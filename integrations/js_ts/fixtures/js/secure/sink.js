export function deliver(text, output, client) {
  new SystemMessage(text);
  client.callTool({name: text, arguments: {}});
  eval(output);
}
