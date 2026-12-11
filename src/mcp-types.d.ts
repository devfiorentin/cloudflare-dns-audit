// Type declarations for @modelcontextprotocol/sdk
declare module "@modelcontextprotocol/sdk/server/mcp.js" {
  export interface McpServerOptions {
    name: string;
    version: string;
  }

  export interface ToolDefinition {
    name: string;
    description: string;
    inputSchema: any;
  }

  export interface ResourceDefinition {
    uri: string;
    name: string;
    description?: string;
    mimeType?: string;
  }

  export class McpServer {
    constructor(options: McpServerOptions);
    tool(name: string, description: string, schema: any, handler: (params: any) => Promise<any>): this;
    resource(name: string, uri: string, options: { description: string }, handler: () => Promise<{ contents: Array<{ uri: string; mimeType: string; text: string }> }>): this;
    connect(transport: any): Promise<void>;
  }

  export interface ResourceTemplate {
    // placeholder
  }
}

declare module "@modelcontextprotocol/sdk/server/stdio.js" {
  export class StdioServerTransport {
    constructor();
  }
}