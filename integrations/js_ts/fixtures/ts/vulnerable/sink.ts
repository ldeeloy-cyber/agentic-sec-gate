export function deliver(text: any, output: any, client: any) {
  new SystemMessage(text);
  client.callTool({name: text, arguments: {}});
  eval(output);
}
