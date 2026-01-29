#!/usr/bin/env node

import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  Tool,
} from "@modelcontextprotocol/sdk/types.js";
import axios, { AxiosInstance, AxiosError } from "axios";

// Configuration
const SHODAN_API_KEY = process.env.SHODAN_API_KEY;
const SHODAN_BASE_URL = "https://api.shodan.io";
const EXPLOITS_BASE_URL = "https://exploits.shodan.io/api";

// Create axios instances
const shodanApi: AxiosInstance = axios.create({
  baseURL: SHODAN_BASE_URL,
  timeout: 30000,
});

const exploitsApi: AxiosInstance = axios.create({
  baseURL: EXPLOITS_BASE_URL,
  timeout: 30000,
});

// Tool definitions
const tools: Tool[] = [
  {
    name: "shodan_search",
    description:
      "Search Shodan for devices matching a query. Uses Shodan's powerful search syntax with filters like 'port:', 'country:', 'org:', 'product:', 'os:', 'vuln:', etc. Returns host information including IP, ports, services, and banners.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description:
            "Shodan search query (e.g., 'apache country:US', 'port:22 org:google', 'product:nginx')",
        },
        page: {
          type: "number",
          description: "Page number for pagination (default: 1)",
        },
        facets: {
          type: "string",
          description:
            "Comma-separated list of facets for summary info (e.g., 'country,port,org')",
        },
        minify: {
          type: "boolean",
          description:
            "Return minimal host info (default: false). Set to true for faster results.",
        },
      },
      required: ["query"],
    },
  },
  {
    name: "shodan_host",
    description:
      "Get all available information about a specific IP address including open ports, services, banners, vulnerabilities (CVEs), SSL certificates, and historical data.",
    inputSchema: {
      type: "object",
      properties: {
        ip: {
          type: "string",
          description: "IP address to look up (e.g., '8.8.8.8')",
        },
        history: {
          type: "boolean",
          description:
            "Include historical banners (default: false). Shows how the host has changed over time.",
        },
        minify: {
          type: "boolean",
          description: "Return only basic host info (default: false)",
        },
      },
      required: ["ip"],
    },
  },
  {
    name: "shodan_count",
    description:
      "Get the total number of results for a search query without consuming query credits. Useful for understanding the scope of a search before running it.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Shodan search query",
        },
        facets: {
          type: "string",
          description:
            "Comma-separated facets for breakdown (e.g., 'country:10,port:5')",
        },
      },
      required: ["query"],
    },
  },
  {
    name: "shodan_exploits_search",
    description:
      "Search the Shodan Exploits database for exploits and vulnerabilities. Includes data from Exploit-DB, CVE, Metasploit, and more.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description:
            "Search query with filters like 'cve:', 'author:', 'platform:', 'type:', 'port:'",
        },
        page: {
          type: "number",
          description: "Page number (100 results per page)",
        },
        facets: {
          type: "string",
          description:
            "Comma-separated facets: author, platform, port, source, type",
        },
      },
      required: ["query"],
    },
  },
  {
    name: "shodan_exploits_count",
    description:
      "Count exploits matching a query without returning individual results.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Search query for exploits",
        },
        facets: {
          type: "string",
          description: "Comma-separated facets for breakdown",
        },
      },
      required: ["query"],
    },
  },
  {
    name: "shodan_scan",
    description:
      "Request Shodan to scan specific IP addresses or network ranges. Each IP consumes 1 scan credit. Returns a scan ID to track progress.",
    inputSchema: {
      type: "object",
      properties: {
        ips: {
          type: "string",
          description:
            "Comma-separated list of IPs or CIDR ranges (e.g., '8.8.8.8,1.1.1.1/24')",
        },
      },
      required: ["ips"],
    },
  },
  {
    name: "shodan_scan_status",
    description: "Check the status of a previously submitted scan.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: {
          type: "string",
          description: "Scan ID returned from shodan_scan",
        },
      },
      required: ["scan_id"],
    },
  },
  {
    name: "shodan_list_scans",
    description: "List all active on-demand scans.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_alert_create",
    description:
      "Create a network alert to monitor IP ranges for changes. Shodan will notify when new services are discovered.",
    inputSchema: {
      type: "object",
      properties: {
        name: {
          type: "string",
          description: "Name for the alert",
        },
        ip: {
          type: "string",
          description:
            "IP range to monitor (CIDR notation, e.g., '198.20.0.0/16')",
        },
        expires: {
          type: "number",
          description: "Expiration time in days (optional)",
        },
      },
      required: ["name", "ip"],
    },
  },
  {
    name: "shodan_alert_list",
    description: "List all active network alerts.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_alert_get",
    description: "Get details for a specific alert.",
    inputSchema: {
      type: "object",
      properties: {
        alert_id: {
          type: "string",
          description: "Alert ID",
        },
      },
      required: ["alert_id"],
    },
  },
  {
    name: "shodan_alert_delete",
    description: "Delete a network alert.",
    inputSchema: {
      type: "object",
      properties: {
        alert_id: {
          type: "string",
          description: "Alert ID to delete",
        },
      },
      required: ["alert_id"],
    },
  },
  {
    name: "shodan_alert_triggers",
    description: "List available alert trigger types.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_dns_resolve",
    description:
      "Resolve hostnames to IP addresses (forward DNS lookup).",
    inputSchema: {
      type: "object",
      properties: {
        hostnames: {
          type: "string",
          description:
            "Comma-separated hostnames (e.g., 'google.com,facebook.com')",
        },
      },
      required: ["hostnames"],
    },
  },
  {
    name: "shodan_dns_reverse",
    description:
      "Look up hostnames for IP addresses (reverse DNS lookup).",
    inputSchema: {
      type: "object",
      properties: {
        ips: {
          type: "string",
          description: "Comma-separated IP addresses",
        },
      },
      required: ["ips"],
    },
  },
  {
    name: "shodan_dns_domain",
    description:
      "Get DNS information for a domain including subdomains and DNS entries. Consumes 1 query credit.",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description: "Domain name (e.g., 'google.com')",
        },
        history: {
          type: "boolean",
          description: "Include historical DNS data",
        },
        type: {
          type: "string",
          description: "Filter by DNS record type (A, AAAA, CNAME, NS, etc.)",
        },
        page: {
          type: "number",
          description: "Page number for pagination",
        },
      },
      required: ["domain"],
    },
  },
  {
    name: "shodan_honeyscore",
    description:
      "Calculate the probability that an IP is a honeypot. Returns a score from 0.0 (not a honeypot) to 1.0 (honeypot).",
    inputSchema: {
      type: "object",
      properties: {
        ip: {
          type: "string",
          description: "IP address to check",
        },
      },
      required: ["ip"],
    },
  },
  {
    name: "shodan_ports",
    description: "List all ports that Shodan crawls on the Internet.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_protocols",
    description: "List all protocols available for on-demand scanning.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_filters",
    description: "List all search filters available in Shodan.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_facets",
    description: "List all facets available for search result breakdowns.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_api_info",
    description:
      "Get information about your API plan including query credits, scan credits, and plan limits.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_account_profile",
    description: "Get account information associated with the API key.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_myip",
    description: "Get your current public IP address as seen by Shodan.",
    inputSchema: {
      type: "object",
      properties: {},
    },
  },
  {
    name: "shodan_saved_queries",
    description: "Browse the directory of saved search queries.",
    inputSchema: {
      type: "object",
      properties: {
        page: {
          type: "number",
          description: "Page number (10 results per page)",
        },
        sort: {
          type: "string",
          description: "Sort order: 'votes' or 'timestamp'",
        },
        order: {
          type: "string",
          description: "Sort direction: 'asc' or 'desc'",
        },
      },
    },
  },
  {
    name: "shodan_search_queries",
    description: "Search the directory of saved queries.",
    inputSchema: {
      type: "object",
      properties: {
        query: {
          type: "string",
          description: "Search term for query directory",
        },
        page: {
          type: "number",
          description: "Page number",
        },
      },
      required: ["query"],
    },
  },
];

// Helper function to make Shodan API calls
async function shodanRequest(
  endpoint: string,
  params: Record<string, unknown> = {},
  method: "GET" | "POST" | "DELETE" | "PUT" = "GET"
): Promise<unknown> {
  if (!SHODAN_API_KEY) {
    throw new Error(
      "SHODAN_API_KEY environment variable is not set. Get your API key from https://account.shodan.io/"
    );
  }

  const requestParams = { ...params, key: SHODAN_API_KEY };

  try {
    let response;
    if (method === "GET") {
      response = await shodanApi.get(endpoint, { params: requestParams });
    } else if (method === "POST") {
      response = await shodanApi.post(endpoint, null, {
        params: requestParams,
      });
    } else if (method === "DELETE") {
      response = await shodanApi.delete(endpoint, { params: requestParams });
    } else {
      response = await shodanApi.put(endpoint, null, { params: requestParams });
    }
    return response.data;
  } catch (error) {
    if (error instanceof AxiosError) {
      const message = error.response?.data?.error || error.message;
      throw new Error(`Shodan API error: ${message}`);
    }
    throw error;
  }
}

// Helper function for Exploits API
async function exploitsRequest(
  endpoint: string,
  params: Record<string, unknown> = {}
): Promise<unknown> {
  if (!SHODAN_API_KEY) {
    throw new Error(
      "SHODAN_API_KEY environment variable is not set. Get your API key from https://account.shodan.io/"
    );
  }

  const requestParams = { ...params, key: SHODAN_API_KEY };

  try {
    const response = await exploitsApi.get(endpoint, { params: requestParams });
    return response.data;
  } catch (error) {
    if (error instanceof AxiosError) {
      const message = error.response?.data?.error || error.message;
      throw new Error(`Shodan Exploits API error: ${message}`);
    }
    throw error;
  }
}

// Tool handler implementation
async function handleTool(
  name: string,
  args: Record<string, unknown>
): Promise<string> {
  switch (name) {
    // Search Methods
    case "shodan_search": {
      const result = await shodanRequest("/shodan/host/search", {
        query: args.query,
        page: args.page,
        facets: args.facets,
        minify: args.minify,
      });
      return JSON.stringify(result, null, 2);
    }

    case "shodan_host": {
      const result = await shodanRequest(`/shodan/host/${args.ip}`, {
        history: args.history,
        minify: args.minify,
      });
      return JSON.stringify(result, null, 2);
    }

    case "shodan_count": {
      const result = await shodanRequest("/shodan/host/count", {
        query: args.query,
        facets: args.facets,
      });
      return JSON.stringify(result, null, 2);
    }

    // Exploits API
    case "shodan_exploits_search": {
      const result = await exploitsRequest("/search", {
        query: args.query,
        page: args.page,
        facets: args.facets,
      });
      return JSON.stringify(result, null, 2);
    }

    case "shodan_exploits_count": {
      const result = await exploitsRequest("/count", {
        query: args.query,
        facets: args.facets,
      });
      return JSON.stringify(result, null, 2);
    }

    // Scanning
    case "shodan_scan": {
      const result = await shodanRequest(
        "/shodan/scan",
        { ips: args.ips },
        "POST"
      );
      return JSON.stringify(result, null, 2);
    }

    case "shodan_scan_status": {
      const result = await shodanRequest(`/shodan/scan/${args.scan_id}`);
      return JSON.stringify(result, null, 2);
    }

    case "shodan_list_scans": {
      const result = await shodanRequest("/shodan/scans");
      return JSON.stringify(result, null, 2);
    }

    // Alerts
    case "shodan_alert_create": {
      const params: Record<string, unknown> = {
        name: args.name,
        "filters[ip]": args.ip,
      };
      if (args.expires) {
        params.expires = args.expires;
      }
      const result = await shodanRequest("/shodan/alert", params, "POST");
      return JSON.stringify(result, null, 2);
    }

    case "shodan_alert_list": {
      const result = await shodanRequest("/shodan/alert/info");
      return JSON.stringify(result, null, 2);
    }

    case "shodan_alert_get": {
      const result = await shodanRequest(`/shodan/alert/${args.alert_id}/info`);
      return JSON.stringify(result, null, 2);
    }

    case "shodan_alert_delete": {
      const result = await shodanRequest(
        `/shodan/alert/${args.alert_id}`,
        {},
        "DELETE"
      );
      return JSON.stringify(result, null, 2);
    }

    case "shodan_alert_triggers": {
      const result = await shodanRequest("/shodan/alert/triggers");
      return JSON.stringify(result, null, 2);
    }

    // DNS
    case "shodan_dns_resolve": {
      const result = await shodanRequest("/dns/resolve", {
        hostnames: args.hostnames,
      });
      return JSON.stringify(result, null, 2);
    }

    case "shodan_dns_reverse": {
      const result = await shodanRequest("/dns/reverse", {
        ips: args.ips,
      });
      return JSON.stringify(result, null, 2);
    }

    case "shodan_dns_domain": {
      const result = await shodanRequest(`/dns/domain/${args.domain}`, {
        history: args.history,
        type: args.type,
        page: args.page,
      });
      return JSON.stringify(result, null, 2);
    }

    // Honeypot Detection
    case "shodan_honeyscore": {
      const result = await shodanRequest(`/labs/honeyscore/${args.ip}`);
      return JSON.stringify(result, null, 2);
    }

    // Utility Methods
    case "shodan_ports": {
      const result = await shodanRequest("/shodan/ports");
      return JSON.stringify(result, null, 2);
    }

    case "shodan_protocols": {
      const result = await shodanRequest("/shodan/protocols");
      return JSON.stringify(result, null, 2);
    }

    case "shodan_filters": {
      const result = await shodanRequest("/shodan/host/search/filters");
      return JSON.stringify(result, null, 2);
    }

    case "shodan_facets": {
      const result = await shodanRequest("/shodan/host/search/facets");
      return JSON.stringify(result, null, 2);
    }

    case "shodan_api_info": {
      const result = await shodanRequest("/api-info");
      return JSON.stringify(result, null, 2);
    }

    case "shodan_account_profile": {
      const result = await shodanRequest("/account/profile");
      return JSON.stringify(result, null, 2);
    }

    case "shodan_myip": {
      const result = await shodanRequest("/tools/myip");
      return JSON.stringify(result, null, 2);
    }

    // Saved Queries
    case "shodan_saved_queries": {
      const result = await shodanRequest("/shodan/query", {
        page: args.page,
        sort: args.sort,
        order: args.order,
      });
      return JSON.stringify(result, null, 2);
    }

    case "shodan_search_queries": {
      const result = await shodanRequest("/shodan/query/search", {
        query: args.query,
        page: args.page,
      });
      return JSON.stringify(result, null, 2);
    }

    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

// Main server setup
async function main() {
  const server = new Server(
    {
      name: "shodan-mcp",
      version: "1.0.0",
    },
    {
      capabilities: {
        tools: {},
      },
    }
  );

  // List tools handler
  server.setRequestHandler(ListToolsRequestSchema, async () => {
    return { tools };
  });

  // Call tool handler
  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    const { name, arguments: args } = request.params;

    try {
      const result = await handleTool(name, args as Record<string, unknown>);
      return {
        content: [{ type: "text", text: result }],
      };
    } catch (error) {
      const errorMessage =
        error instanceof Error ? error.message : String(error);
      return {
        content: [{ type: "text", text: `Error: ${errorMessage}` }],
        isError: true,
      };
    }
  });

  // Start server
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("Shodan MCP server running on stdio");
}

main().catch((error) => {
  console.error("Fatal error:", error);
  process.exit(1);
});
