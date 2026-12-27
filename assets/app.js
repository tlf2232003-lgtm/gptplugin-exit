(function () {
  'use strict';

  var isNode = typeof module !== 'undefined' && module.exports;
  var yaml = isNode ? require('./js-yaml.min.js') : window.jsyaml;
  var MASK = '[REDACTED]';
  var FAQ_URL = 'https://help.openai.com/en/articles/20001519-custom-gpt-retirement-and-migration-faq';

  var SECRET_KEY = /(?:api[_-]?key|apikey|secret|password|passwd|pwd|access[_-]?token|refresh[_-]?token|auth[_-]?token|bearer[_-]?token|private[_-]?key|client[_-]?secret|authorization|credentials?|^token$|[_-]token$|^cookie$|^set-cookie$)/i;

  function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
  function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function define(o, k, v) {
    Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });
    return o;
  }

  function redactText(input) {
    var s = String(input == null ? '' : input);
    s = s.replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, MASK);
    s = s.replace(/\b(?:sk-(?:proj-|ant-|svcacct-|admin-)?[A-Za-z0-9_-]{12,}|[sr]k_(?:live|test)_[A-Za-z0-9]{10,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|shpat_[A-Za-z0-9]{10,}|fo1_[A-Za-z0-9._-]{12,})/g, MASK);
    s = s.replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, MASK);
    s = s.replace(/\b(Bearer|Basic)\s+(?!\[REDACTED\])[A-Za-z0-9._~+\/-]{8,}={0,2}/gi, '$1 ' + MASK);
    s = s.replace(/\b(https?:\/\/)[^\s\/:@]+:[^\s\/@]+@/gi, '$1' + MASK + '@');
    s = s.replace(/((?:["']?)(?:[A-Za-z0-9]+[_-])*(?:api[_-]?key|apikey|client[_-]?secret|secret|password|passwd|access[_-]?token|refresh[_-]?token|auth[_-]?token|token|private[_-]?key|authorization)(?:["']?)[ \t]*[:=][ \t]*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;&}\]]+)/gi, function (all, prefix, value) {
      if (value === '{' || value === '[') return all;
      var q = value[0] === '"' || value[0] === "'" ? value[0] : '';
      var inner = q ? value.slice(1, -1) : value;
      if (!inner || inner === MASK || /^(?:null|true|false)$/i.test(inner)) return all;
      if (/^(?:Bearer|Basic)$/i.test(inner)) return all;
      return prefix + q + MASK + q;
    });
    return s;
  }

  function countMasks(v) {
    var s = typeof v === 'string' ? v : JSON.stringify(v) || '';
    return (s.match(/\[REDACTED\]/g) || []).length;
  }

  function sanitize(value) {
    var nodes = 0;
    function walk(v, depth, stack, key) {
      if (++nodes > 50000 || depth > 80) throw new Error('The input is too large or too deeply nested.');
      if (typeof v === 'string') return redactText(v);
      if (v === null || typeof v !== 'object') return v;
      if (stack.indexOf(v) !== -1) throw new Error('Cyclic YAML aliases are not supported.');
      var next = stack.concat([v]);
      if (Array.isArray(v)) return v.map(function (x) { return walk(x, depth + 1, next, ''); });
      if (v instanceof Date) return v.toISOString();
      var out = {};
      var sensitiveName = typeof v.name === 'string' && SECRET_KEY.test(v.name);
      Object.keys(v).forEach(function (k) {
        if (k === '__proto__' || k === 'constructor' || k === 'prototype') {
          throw new Error('The input contains an unsupported object key.');
        }
        var child = v[k];
        var safeKey = redactText(k);
        var sensitive = SECRET_KEY.test(k);
        if (sensitive && child !== null && typeof child !== 'object' && child !== '' && typeof child !== 'boolean') {
          define(out, safeKey, MASK);
        } else if ((sensitive || sensitiveName) && isObj(child) && k !== 'properties') {
          var cleaned = walk(child, depth + 1, next, k);
          if (sensitive) cleaned = redactSchemaValues(cleaned);
          define(out, safeKey, cleaned);
        } else {
          define(out, safeKey, walk(child, depth + 1, next, k));
        }
      });
      if (sensitiveName) out = redactSchemaValues(out);
      return out;
    }
    return walk(value, 0, [], '');
  }

  function redactSchemaValues(obj) {
    if (!isObj(obj)) return obj;
    ['default', 'example', 'examples', 'enum', 'const'].forEach(function (k) {
      if (own(obj, k)) {
        if (k === 'enum' || k === 'examples' && Array.isArray(obj[k])) obj[k] = Array.isArray(obj[k]) ? obj[k].map(function () { return MASK; }) : MASK;
        else if (k === 'examples' && isObj(obj[k])) {
          Object.keys(obj[k]).forEach(function (n) { obj[k][n] = { value: MASK }; });
        } else obj[k] = MASK;
      }
    });
    if (isObj(obj.schema)) redactSchemaValues(obj.schema);
    return obj;
  }

  function parseData(text, label) {
    var t = String(text || '').replace(/^\uFEFF/, '').trim();
    if (!t) return null;
    if (t.length > 5 * 1024 * 1024) throw new Error(label + ' exceeds the 5 MB limit.');
    try {
      if (t[0] === '{' || t[0] === '[') {
        try { return JSON.parse(t); } catch (e) {
          // Flow-style YAML can also start with a brace or bracket.
        }
      }
      return yaml.load(t, { schema: yaml.JSON_SCHEMA });
    } catch (e) {
      var where = e && e.mark && typeof e.mark.line === 'number' ? ' near line ' + (e.mark.line + 1) : '';
      throw new Error(label + ' could not be parsed as JSON or YAML' + where + '.');
    }
  }

  function redactDocument(text, label) {
    if (!String(text || '').trim()) return '';
    var parsed;
    try { parsed = parseData(text, label); }
    catch (e) { return redactText(text); }
    var clean = sanitize(parsed);
    if (countMasks(clean) > countMasks(String(text))) return JSON.stringify(clean, null, 2);
    return redactText(text);
  }

  function resolveRef(root, ref) {
    if (typeof ref !== 'string' || ref[0] !== '#') throw new Error('External $ref');
    if (ref === '#') return root;
    if (ref.slice(0, 2) !== '#/') throw new Error('Unsupported $ref');
    var cur = root;
    var parts = ref.slice(2).split('/');
    for (var i = 0; i < parts.length; i++) {
      var p;
      try { p = decodeURIComponent(parts[i]); } catch (e) { p = parts[i]; }
      p = p.replace(/~1/g, '/').replace(/~0/g, '~');
      if (!cur || typeof cur !== 'object' || !own(cur, p)) throw new Error('Missing $ref');
      cur = cur[p];
    }
    return cur;
  }

  function makeResolver(root, warnings) {
    var budget = 0;
    function warn(msg) { if (warnings.indexOf(msg) === -1) warnings.push(msg); }
    function resolve(v, stack, depth) {
      stack = stack || [];
      depth = depth || 0;
      if (++budget > 100000) throw new Error('The Actions specification expands into too many references.');
      if (depth > 40) {
        warn('Some deeply nested schemas were left as generic schemas. Review them before use.');
        return {};
      }
      if (Array.isArray(v)) return v.map(function (x) { return resolve(x, stack, depth + 1); });
      if (!isObj(v)) return v;
      var base = {};
      if (own(v, '$ref')) {
        var ref = v.$ref;
        if (stack.indexOf(ref) !== -1) {
          warn('Recursive schema reference ' + ref + ' was simplified. Review the generated tool schema.');
        } else {
          try {
            base = resolve(resolveRef(root, ref), stack.concat([ref]), depth + 1);
          } catch (e) {
            if (/too many references/.test(e.message)) throw e;
            warn('Could not resolve ' + ref + '. External references are never fetched; review this part manually.');
          }
        }
        if (!isObj(base)) base = {};
      }
      var out = Object.assign({}, base);
      Object.keys(v).forEach(function (k) {
        if (k === '$ref') return;
        define(out, k, resolve(v[k], stack, depth + 1));
      });
      return out;
    }
    return resolve;
  }

  function normalizeSchema(s) {
    if (Array.isArray(s)) return s.map(normalizeSchema);
    if (!isObj(s)) return s;
    var out = {};
    Object.keys(s).forEach(function (k) {
      if (k === 'nullable' || k === 'xml' || k === 'externalDocs') return;
      if (k === 'properties' || k === 'patternProperties' || k === '$defs' || k === 'definitions') {
        var props = {};
        if (isObj(s[k])) Object.keys(s[k]).forEach(function (p) { define(props, p, normalizeSchema(s[k][p])); });
        define(out, k, props);
      } else {
        define(out, k, normalizeSchema(s[k]));
      }
    });
    if (s.nullable === true) {
      if (typeof out.type === 'string') out.type = [out.type, 'null'];
      else if (Array.isArray(out.type)) { if (out.type.indexOf('null') === -1) out.type = out.type.concat(['null']); }
      else return { anyOf: [out, { type: 'null' }] };
    }
    return out;
  }

  function safeName(s) {
    var n = String(s || '').replace(/[^A-Za-z0-9_-]+/g, '_').replace(/^_+|_+$/g, '');
    return (n || 'operation').slice(0, 64);
  }
  function unique(base, used) {
    var name = base, i = 2;
    while (used.indexOf(name) !== -1) {
      var suffix = '_' + i++;
      name = base.slice(0, 64 - suffix.length) + suffix;
    }
    used.push(name);
    return name;
  }

  function convertActions(spec, warnings) {
    if (!isObj(spec)) throw new Error('Actions must be an OpenAPI 3.x or Swagger 2.0 object.');
    var swagger = String(spec.swagger || '') === '2.0';
    if (!swagger && !/^3\./.test(String(spec.openapi || ''))) {
      throw new Error('Actions must declare openapi: 3.x or swagger: "2.0".');
    }
    if (!isObj(spec.paths)) throw new Error('The Actions specification has no paths object.');
    var resolve = makeResolver(spec, warnings);
    function warn(msg) { if (warnings.indexOf(msg) === -1) warnings.push(msg); }

    var baseUrl = '';
    if (swagger) {
      if (spec.host) baseUrl = ((spec.schemes && spec.schemes[0]) || 'https') + '://' + spec.host + (spec.basePath || '');
      else baseUrl = spec.basePath || '';
    } else if (Array.isArray(spec.servers) && spec.servers[0]) {
      baseUrl = serverUrl(spec.servers[0]);
    }

    var schemes = swagger ? (spec.securityDefinitions || {}) : ((spec.components && spec.components.securitySchemes) || {});
    var auth = {};
    Object.keys(isObj(schemes) ? schemes : {}).forEach(function (name) {
      var sc = resolve(schemes[name]);
      var env = 'MCP_AUTH_' + safeName(name).replace(/-/g, '_').toUpperCase();
      define(auth, name, {
        type: sc.type || 'unknown',
        scheme: sc.scheme || '',
        in: sc.in || '',
        name: sc.name || '',
        env: env
      });
      if (sc.type === 'oauth2' || sc.type === 'openIdConnect' || sc.type === 'mutualTLS') {
        warn('Authentication "' + name + '" (' + sc.type + ') needs a separate implementation. The skeleton only reserves an environment variable.');
      }
    });

    var tools = [], used = [];
    var methods = ['get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'];
    Object.keys(spec.paths).forEach(function (path) {
      var item = resolve(spec.paths[path]);
      if (!isObj(item)) return;
      methods.forEach(function (method) {
        if (!isObj(item[method])) return;
        var op = item[method];
        var name = unique(safeName(op.operationId || method + '_' + path), used);
        var params = {};
        (Array.isArray(item.parameters) ? item.parameters : []).concat(Array.isArray(op.parameters) ? op.parameters : []).forEach(function (p) {
          if (isObj(p)) define(params, String(p.in) + ':' + String(p.name), p);
        });

        var properties = {}, required = [], mapping = [], propNames = [];
        function addProp(base, schema, location, original, req) {
          var pn = unique(base, propNames);
          define(properties, pn, normalizeSchema(schema || {}));
          if (req) required.push(pn);
          mapping.push({ property: pn, location: location, name: original });
        }

        var body = null;
        Object.keys(params).forEach(function (key) {
          var p = params[key];
          if (p.in === 'body') {
            body = { required: !!p.required, schema: p.schema || {}, contentType: 'application/json' };
            return;
          }
          if (p.in === 'formData') {
            warn(name + ': Swagger formData parameters require manual implementation.');
            addProp(p.name, { type: p.type || 'string', description: p.description || '' }, 'formData', p.name, !!p.required);
            return;
          }
          var schema = p.schema;
          if (!schema) {
            schema = {};
            ['type', 'format', 'items', 'enum', 'default', 'minimum', 'maximum'].forEach(function (k) {
              if (own(p, k)) define(schema, k, p[k]);
            });
          }
          schema = Object.assign({}, schema);
          if (p.description && !schema.description) schema.description = p.description;
          addProp(String(p.name || 'parameter'), schema, p.in || 'query', p.name, !!p.required || p.in === 'path');
        });

        if (isObj(op.requestBody)) {
          var content = isObj(op.requestBody.content) ? op.requestBody.content : {};
          var types = Object.keys(content);
          var ct = types.find(function (t) { return t === 'application/json'; }) ||
                   types.find(function (t) { return /\+json$/.test(t); }) || types[0];
          if (ct) {
            body = { required: !!op.requestBody.required, schema: (content[ct] && content[ct].schema) || {}, contentType: ct };
            if (!/json/.test(ct)) warn(name + ': request content type ' + ct + ' requires manual implementation.');
          }
        }
        if (body) {
          var bs = normalizeSchema(body.schema);
          var flat = isObj(bs) && isObj(bs.properties) && (bs.type === 'object' || bs.type === undefined) &&
            !bs.oneOf && !bs.anyOf && !bs.allOf &&
            Object.keys(bs.properties).every(function (p) { return propNames.indexOf(p) === -1; });
          if (flat) {
            Object.keys(bs.properties).forEach(function (p) {
              if (isObj(bs.properties[p]) && bs.properties[p].readOnly) return;
              var req = !!body.required && Array.isArray(bs.required) && bs.required.indexOf(p) !== -1;
              addProp(p, bs.properties[p], 'bodyField', p, req);
            });
          } else {
            addProp('body', bs, 'body', 'body', !!body.required);
          }
        }

        var security = own(op, 'security') ? op.security : (spec.security || []);
        var toolBase = baseUrl;
        if (Array.isArray(op.servers) && op.servers[0]) toolBase = serverUrl(op.servers[0]);
        else if (Array.isArray(item.servers) && item.servers[0]) toolBase = serverUrl(item.servers[0]);
        if (!/^https?:\/\//i.test(toolBase)) warn(name + ': set an absolute API base URL before enabling requests.');

        var description = String(op.summary || op.description || (method.toUpperCase() + ' ' + path));
        if (op.summary && op.description && op.summary !== op.description) description += '\n\n' + op.description;
        tools.push({
          name: name,
          description: description,
          inputSchema: { type: 'object', properties: properties, required: required, additionalProperties: false },
          annotations: {
            readOnlyHint: method === 'get' || method === 'head',
            destructiveHint: method === 'delete' || method === 'put' || method === 'patch',
            openWorldHint: true
          },
          request: {
            method: method.toUpperCase(),
            path: path,
            baseUrl: toolBase,
            mapping: mapping,
            contentType: body ? body.contentType : null,
            security: Array.isArray(security) ? security : []
          }
        });
      });
    });
    if (!tools.length) warn('No operations were found in the Actions specification.');
    return { tools: tools, auth: auth };
  }

  function serverUrl(server) {
    if (!isObj(server)) return '';
    return String(server.url || '').replace(/\{([^}]+)\}/g, function (all, k) {
      var v = server.variables && server.variables[k];
      return v && v.default !== undefined ? String(v.default) : all;
    });
  }

  function buildServer(tools, auth) {
    var data = JSON.stringify({ tools: tools, auth: auth }, null, 2);
    return [
      "'use strict';",
      "// GPTPluginExit generated MCP stdio skeleton. Requires Node.js 18+.",
      "// Review every operation before setting MCP_ENABLE_REQUESTS=true.",
      "// Until then, tool calls return an error and make no network requests.",
      "const readline = require('node:readline');",
      "const data = " + data + ";",
      "",
      "function send(message) { process.stdout.write(JSON.stringify(message) + '\\n'); }",
      "function own(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }",
      "",
      "async function callTool(tool, args) {",
      "  if (process.env.MCP_ENABLE_REQUESTS !== 'true') {",
      "    throw new Error('This is an MCP skeleton. Review the generated server and set MCP_ENABLE_REQUESTS=true to enable API requests.');",
      "  }",
      "  if (!args || typeof args !== 'object' || Array.isArray(args)) throw new Error('Arguments must be an object.');",
      "  for (const key of tool.inputSchema.required) {",
      "    if (!own(args, key)) throw new Error('Missing required argument: ' + key);",
      "  }",
      "  for (const key of Object.keys(args)) {",
      "    if (!own(tool.inputSchema.properties, key)) throw new Error('Unknown argument: ' + key);",
      "  }",
      "  const r = tool.request;",
      "  let path = r.path;",
      "  const query = new URLSearchParams();",
      "  const headers = {};",
      "  let body;",
      "  for (const m of r.mapping) {",
      "    if (!own(args, m.property)) continue;",
      "    const value = args[m.property];",
      "    if (m.location === 'path') path = path.replace('{' + m.name + '}', encodeURIComponent(String(value)));",
      "    else if (m.location === 'query') {",
      "      if (Array.isArray(value)) value.forEach(v => query.append(m.name, String(v)));",
      "      else if (value !== null && typeof value === 'object') throw new Error('Object query parameters need custom serialization.');",
      "      else query.append(m.name, String(value));",
      "    } else if (m.location === 'header') headers[m.name] = String(value);",
      "    else if (m.location === 'bodyField') { body = body || {}; Object.defineProperty(body, m.name, { value, enumerable: true, writable: true, configurable: true }); }",
      "    else if (m.location === 'body') body = value;",
      "    else throw new Error('Unsupported parameter location: ' + m.location);",
      "  }",
      "  if (/\\{[^}]+\\}/.test(path)) throw new Error('Unresolved path parameter.');",
      "  if (r.security.length) {",
      "    let satisfied = false;",
      "    for (const alternative of r.security) {",
      "      const names = Object.keys(alternative);",
      "      if (names.every(n => data.auth[n] && (data.auth[n].type === 'apiKey' || (data.auth[n].type === 'http' && /^(bearer|basic)$/i.test(data.auth[n].scheme))) && process.env[data.auth[n].env])) {",
      "        for (const n of names) {",
      "          const a = data.auth[n], secret = process.env[a.env];",
      "          if (a.type === 'apiKey') {",
      "            if (a.in === 'header') headers[a.name] = secret;",
      "            else if (a.in === 'query') query.set(a.name, secret);",
      "            else if (a.in === 'cookie') headers.Cookie = (headers.Cookie ? headers.Cookie + '; ' : '') + a.name + '=' + encodeURIComponent(secret);",
      "            else throw new Error('Unsupported API key location.');",
      "          } else {",
      "            headers.Authorization = (/^basic$/i.test(a.scheme) ? 'Basic ' : 'Bearer ') + secret;",
      "          }",
      "        }",
      "        satisfied = true;",
      "        break;",
      "      }",
      "    }",
      "    if (!satisfied) throw new Error('Authentication is missing or requires manual implementation.');",
      "  }",
      "  const base = process.env.MCP_API_BASE_URL || r.baseUrl;",
      "  const url = new URL(base.replace(/\\/+$/, '') + path);",
      "  if (url.protocol !== 'https:' && url.protocol !== 'http:') throw new Error('Only HTTP(S) APIs are supported.');",
      "  for (const [k, v] of query) url.searchParams.append(k, v);",
      "  const options = { method: r.method, headers, redirect: 'error', signal: AbortSignal.timeout(30000) };",
      "  if (body !== undefined) {",
      "    if (!r.contentType || !/json/.test(r.contentType)) throw new Error('Non-JSON request bodies need custom implementation.');",
      "    headers['Content-Type'] = r.contentType;",
      "    body = JSON.stringify(body);",
      "    options.body = body;",
      "  }",
      "  const response = await fetch(url, options);",
      "  const text = await response.text();",
      "  return { content: [{ type: 'text', text: text }], isError: !response.ok };",
      "}",
      "",
      "async function handle(msg) {",
      "  if (!msg || typeof msg !== 'object' || msg.id === undefined) return;",
      "  try {",
      "    let result;",
      "    if (msg.method === 'initialize') {",
      "      const supported = ['2024-11-05', '2025-03-26', '2025-06-18'];",
      "      const requested = msg.params && msg.params.protocolVersion;",
      "      result = { protocolVersion: supported.includes(requested) ? requested : '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'gptpluginexit-server', version: '1.0.0' } };",
      "    } else if (msg.method === 'ping') result = {};",
      "    else if (msg.method === 'tools/list') {",
      "      result = { tools: data.tools.map(t => ({ name: t.name, description: t.description, inputSchema: t.inputSchema, annotations: t.annotations })) };",
      "    } else if (msg.method === 'tools/call') {",
      "      const p = msg.params || {};",
      "      const tool = data.tools.find(t => t.name === p.name);",
      "      if (!tool) throw new Error('Unknown tool.');",
      "      try { result = await callTool(tool, p.arguments || {}); }",
      "      catch (e) { result = { content: [{ type: 'text', text: String(e.message || e) }], isError: true }; }",
      "    } else {",
      "      send({ jsonrpc: '2.0', id: msg.id, error: { code: -32601, message: 'Method not found' } });",
      "      return;",
      "    }",
      "    send({ jsonrpc: '2.0', id: msg.id, result });",
      "  } catch (e) {",
      "    send({ jsonrpc: '2.0', id: msg.id, error: { code: -32603, message: 'Internal error' } });",
      "  }",
      "}",
      "",
      "const rl = readline.createInterface({ input: process.stdin });",
      "rl.on('line', line => {",
      "  if (!line.trim()) return;",
      "  let msg;",
      "  try { msg = JSON.parse(line); }",
      "  catch (e) { send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }); return; }",
      "  handle(msg);",
      "});",
      ""
    ].join('\n');
  }

  function checklist(tools, knowledge, auth) {
    var lines = [
      '# Custom GPT migration checklist',
      '',
      'Official source: ' + FAQ_URL,
      '',
      '- [ ] Check whether an official migration to a ChatGPT plugin is available for your workspace.',
      '- [ ] Review the generated instructions and paste them into a ChatGPT Project.',
      '- [ ] Review and add your reference files to the Project.'
    ];
    knowledge.forEach(function (k) {
      lines.push('  - [ ] ' + k.name + (k.binary ? ' (original file; contents were not read)' : ''));
    });
    lines.push('- [ ] Keep existing conversations in chat history; they cannot be moved into a Project.');
    if (tools.length) {
      lines.push('- [ ] Review and rebuild custom Actions; they do not transfer automatically.');
      tools.forEach(function (t) {
        lines.push('  - [ ] ' + t.name + ' — ' + t.request.method + ' ' + t.request.path);
      });
    }
    Object.keys(auth).forEach(function (name) {
      lines.push('- [ ] Configure ' + auth[name].env + ' locally for authentication "' + name + '".');
    });
    lines.push(
      '- [ ] Reconfigure sharing manually. Projects do not transfer custom Actions or sharing settings.',
      '- [ ] Test the new setup before sharing it. Rebuilt connections may not have every original capability.',
      ''
    );
    return lines.join('\n');
  }

  function convertOne(input, pro) {
    input = input || {};
    var name = redactText(String(input.name || '').trim() || 'My GPT');
    var instructions = redactText(input.instructions || '');
    var knowledge = (input.knowledge || []).map(function (k) {
      return {
        name: redactText(k.name || 'knowledge.txt'),
        content: k.binary ? '' : redactText(k.content || ''),
        binary: !!k.binary
      };
    });
    var actions = input.actions || [];
    if (!pro && (knowledge.length > 1 || actions.length > 1)) {
      throw new Error('The free version converts one GPT with up to one knowledge file and one Actions specification. Use Pro for multiple files.');
    }
    if (!instructions.trim() && !knowledge.length && !actions.length) {
      throw new Error('Add saved instructions, a knowledge file, or an Actions specification.');
    }

    var warnings = [], tools = [], auth = {}, used = [];
    actions.forEach(function (a, i) {
      var spec = typeof a === 'string' ? parseData(a, 'Actions specification ' + (i + 1)) : a;
      if (spec == null) return;
      var converted = convertActions(sanitize(spec), warnings);
      var rename = {};
      Object.keys(converted.auth).forEach(function (n) {
        var target = n, j = 2;
        while (own(auth, target)) target = n + '_' + j++;
        define(rename, n, target);
        var entry = Object.assign({}, converted.auth[n]);
        if (target !== n) entry.env = 'MCP_AUTH_' + safeName(target).replace(/-/g, '_').toUpperCase();
        define(auth, target, entry);
      });
      converted.tools.forEach(function (t) {
        t.name = unique(t.name, used);
        t.request.security = t.request.security.map(function (alt) {
          var out = {};
          if (isObj(alt)) Object.keys(alt).forEach(function (n) { define(out, own(rename, n) ? rename[n] : n, alt[n]); });
          return out;
        });
        tools.push(t);
      });
    });

    var project = [
      '# ' + name.replace(/[\r\n]+/g, ' '),
      '',
      '## Project instructions',
      '',
      instructions.trim() || '(No saved instructions were provided.)',
      ''
    ];
    if (knowledge.length) {
      project.push('## Reference files', '', 'Add the following reference files to your ChatGPT Project:', '');
      knowledge.forEach(function (k) { project.push('- ' + k.name.replace(/[\r\n]+/g, ' ')); });
      project.push('', 'Use these reference files when answering questions within this Project.', '');
    }
    if (tools.length) {
      project.push('## External actions', '', 'The original GPT used external Actions. Use only the connections that have been rebuilt and made available in this Project. If a connection is unavailable, tell the user instead of claiming that the action was completed.', '');
      tools.forEach(function (t) {
        project.push('- `' + t.name + '`: ' + t.description.split('\n')[0]);
      });
      project.push('');
    }

    var knowledgeFiles = knowledge.filter(function (k) { return !k.binary; });
    knowledge.forEach(function (k) {
      if (k.binary) warnings.push(k.name + ': only the filename was recorded. Review and add the original file manually; its contents were not scanned for secrets.');
    });

    var publicTools = tools.map(function (t) {
      return { name: t.name, description: t.description, inputSchema: t.inputSchema, annotations: t.annotations };
    });
    var result = {
      name: name,
      project: project.join('\n'),
      knowledge: knowledgeFiles,
      tools: publicTools,
      server: tools.length ? buildServer(tools, auth) : '',
      checklist: checklist(tools, knowledge, auth),
      warnings: warnings,
      auth: auth
    };
    result.redactions = countMasks({
      name: result.name,
      instructions: instructions,
      knowledge: knowledge,
      tools: result.tools,
      server: result.server
    });
    // Avoid double counting secrets repeated across generated outputs.
    var sourceMasks = countMasks(name) + countMasks(instructions) + countMasks(knowledge);
    actions.forEach(function (a) {
      var spec = typeof a === 'string' ? parseData(a, 'Actions specification') : a;
      sourceMasks += countMasks(sanitize(spec));
    });
    result.redactions = sourceMasks;
    return result;
  }

  function convertBatch(text) {
    var data = parseData(text, 'Batch input');
    if (!Array.isArray(data) || !data.length) throw new Error('Batch input must be a non-empty JSON or YAML array of saved GPTs.');
    if (data.length > 100) throw new Error('Batch input is limited to 100 GPTs.');
    return data.map(function (g, i) {
      if (!isObj(g)) throw new Error('Batch item ' + (i + 1) + ' must be an object.');
      var knowledge = g.knowledge || [];
      if (!Array.isArray(knowledge)) throw new Error('Batch item ' + (i + 1) + ': knowledge must be an array.');
      knowledge = knowledge.map(function (k, j) {
        if (typeof k === 'string') return { name: 'knowledge-' + (j + 1) + '.txt', content: k };
        if (!isObj(k)) throw new Error('Batch item ' + (i + 1) + ': invalid knowledge entry.');
        return { name: String(k.name || 'knowledge-' + (j + 1) + '.txt'), content: String(k.content || '') };
      });
      var actions = g.actions || [];
      if (!Array.isArray(actions)) actions = [actions];
      try {
        return convertOne({
          name: String(g.name || 'GPT ' + (i + 1)),
          instructions: String(g.instructions || ''),
          knowledge: knowledge,
          actions: actions
        }, true);
      } catch (e) {
        throw new Error('Batch item ' + (i + 1) + ': ' + e.message);
      }
    });
  }

  // Store-only ZIP writer for downloading a complete local bundle.
  var CRC_TABLE = (function () {
    var table = new Uint32Array(256);
    for (var n = 0; n < 256; n++) {
      var c = n;
      for (var k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      table[n] = c >>> 0;
    }
    return table;
  })();
  function crc32(bytes) {
    var c = 0xffffffff;
    for (var i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 255] ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  }
  function makeZip(files) {
    var enc = new TextEncoder();
    var parts = [], central = [], offset = 0, centralSize = 0;
    files.forEach(function (f) {
      var name = enc.encode(f.name), data = enc.encode(f.content), crc = crc32(data);
      var local = new Uint8Array(30 + name.length), lv = new DataView(local.buffer);
      lv.setUint32(0, 0x04034b50, true);
      lv.setUint16(4, 20, true);
      lv.setUint16(6, 0x0800, true);
      lv.setUint16(12, 33, true);
      lv.setUint32(14, crc, true);
      lv.setUint32(18, data.length, true);
      lv.setUint32(22, data.length, true);
      lv.setUint16(26, name.length, true);
      local.set(name, 30);
      parts.push(local, data);

      var cd = new Uint8Array(46 + name.length), cv = new DataView(cd.buffer);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true);
      cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(14, 33, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, data.length, true);
      cv.setUint32(24, data.length, true);
      cv.setUint16(28, name.length, true);
      cv.setUint32(42, offset, true);
      cd.set(name, 46);
      central.push(cd);
      centralSize += cd.length;
      offset += local.length + data.length;
    });
    var end = new Uint8Array(22), ev = new DataView(end.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(8, files.length, true);
    ev.setUint16(10, files.length, true);
    ev.setUint32(12, centralSize, true);
    ev.setUint32(16, offset, true);
    var out = new Uint8Array(offset + centralSize + 22), pos = 0;
    parts.concat(central, [end]).forEach(function (p) { out.set(p, pos); pos += p.length; });
    return out;
  }

  function fileName(s) {
    var base = String(s || 'file').split(/[\\/]/).pop();
    return base.replace(/[^A-Za-z0-9._-]+/g, '_').replace(/^\.+/, '') || 'file';
  }
  function bundleFiles(results) {
    var files = [];
    results.forEach(function (r, i) {
      var dir = (i + 1) + '-' + safeName(r.name) + '/';
      files.push({ name: dir + 'project-instructions.md', content: r.project });
      files.push({ name: dir + 'migration-checklist.md', content: r.checklist });
      var used = [];
      r.knowledge.forEach(function (k) {
        var n = fileName(k.name), original = n, j = 2;
        while (used.indexOf(n) !== -1) n = (j++) + '-' + original;
        used.push(n);
        files.push({ name: dir + 'knowledge/' + n, content: k.content });
      });
      if (r.server) {
        files.push({ name: dir + 'mcp-server.cjs', content: r.server });
        files.push({ name: dir + 'mcp-tools.json', content: JSON.stringify({ tools: r.tools }, null, 2) });
      }
    });
    return files;
  }

  var api = {
    redactText: redactText,
    sanitize: sanitize,
    parseData: parseData,
    convertOne: convertOne,
    convertBatch: convertBatch,
    makeZip: makeZip,
    bundleFiles: bundleFiles
  };
  if (isNode) {
    module.exports = api;
    return;
  }

  function init() {
    var el = function (id) { return document.getElementById(id); };
    var cfg = window.APP_CONFIG || {};
    var aff = window.APP_AFFILIATES || {};
    var pro = !!cfg.proPreunlocked;
    var knowledgeFiles = [], actionFiles = [], results = [];
    var loadVersion = 0;

    function status(message, error) {
      el('status').textContent = message;
      el('status').className = error ? 'alert danger' : 'muted';
    }
    function download(name, content, type) {
      var blob = new Blob([content], { type: type || 'text/plain;charset=utf-8' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = name;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
    }
    function invalidate() {
      results = [];
      el('outputCard').hidden = true;
      ['projectOut', 'mcpOut', 'checklistOut', 'warningsOut'].forEach(function (id) { el(id).textContent = ''; });
      el('resultSelect').textContent = '';
    }
    function updatePro() {
      el('proPriceBadge').textContent = cfg.priceProvisional || cfg.priceUsd == null
        ? 'Pro offline pack'
        : 'Pro $' + cfg.priceUsd + ' one-time';
      el('batchControls').hidden = !pro;
      el('proUnlockRow').hidden = pro;
      el('proStatus').textContent = pro
        ? 'Pro unlocked: convert multiple knowledge files, multiple Actions specifications, or a batch of saved GPTs.'
        : 'Pro adds multiple knowledge files and Actions specifications per GPT, plus batch conversion of saved GPTs.';
      el('knowledgeFiles').multiple = pro;
      el('actionFiles').multiple = pro;
      el('btnBundle').hidden = !pro;
    }
    function showResult() {
      var r = results[Number(el('resultSelect').value) || 0];
      if (!r) return;
      el('projectOut').textContent = r.project;
      el('mcpOut').textContent = r.server || 'No Actions specification was provided.';
      el('checklistOut').textContent = r.checklist;
      el('warningsOut').textContent = r.warnings.join('\n');
      el('warningsWrap').hidden = !r.warnings.length;
      el('btnServer').disabled = !r.server;
    }
    function display(next) {
      results = next;
      el('resultSelect').textContent = '';
      results.forEach(function (r, i) {
        var o = document.createElement('option');
        o.value = String(i);
        o.textContent = (i + 1) + '. ' + r.name;
        el('resultSelect').appendChild(o);
      });
      el('resultSelectWrap').hidden = results.length < 2;
      el('outputCard').hidden = false;
      showResult();
      var count = results.reduce(function (n, r) { return n + r.redactions; }, 0);
      var toolCount = results.reduce(function (n, r) { return n + r.tools.length; }, 0);
      status('Converted ' + results.length + ' GPT' + (results.length === 1 ? '' : 's') + ' locally; generated ' + toolCount + ' MCP tool' + (toolCount === 1 ? '' : 's') + '. Masked secret occurrences: ' + count + '. Review all output before sharing; automated masking cannot detect every secret.', false);
    }

    function isTextFile(f) {
      return /\.(txt|md|markdown|csv|tsv|json|ya?ml|html?|xml|log|js|ts|py|css)$/i.test(f.name) ||
        /^text\//i.test(f.type || '');
    }
    async function readFile(f, allowBinary) {
      if (allowBinary && !isTextFile(f)) return { name: redactText(f.name), content: '', binary: true };
      if (f.size > 5 * 1024 * 1024) throw new Error('Each text file must be 5 MB or smaller.');
      return { name: redactText(f.name), content: await f.text(), binary: false };
    }
    function listFiles() {
      el('knowledgeStatus').textContent = knowledgeFiles.length
        ? 'Local knowledge files: ' + knowledgeFiles.map(function (f) { return f.name; }).join(', ')
        : '';
      el('actionStatus').textContent = actionFiles.length
        ? 'Local Actions files: ' + actionFiles.map(function (f) { return f.name; }).join(', ')
        : '';
    }

    el('knowledgeFiles').addEventListener('change', async function (e) {
      invalidate();
      var version = ++loadVersion;
      try {
        var files = Array.from(e.target.files || []);
        if (!pro && files.length > 1) throw new Error('The free version accepts one knowledge file.');
        var loaded = await Promise.all(files.map(function (f) { return readFile(f, true); }));
        if (version !== loadVersion) return;
        knowledgeFiles = loaded.map(function (f) { return { name: f.name, content: redactText(f.content), binary: f.binary }; });
        listFiles();
        status('', false);
      } catch (err) {
        knowledgeFiles = [];
        listFiles();
        status(err.message, true);
      }
      e.target.value = '';
    });

    el('actionFiles').addEventListener('change', async function (e) {
      invalidate();
      try {
        var files = Array.from(e.target.files || []);
        if (!pro && files.length > 1) throw new Error('The free version accepts one Actions specification.');
        var loaded = await Promise.all(files.map(function (f) { return readFile(f, false); }));
        actionFiles = loaded.map(function (f) { return { name: f.name, content: redactDocument(f.content, 'Actions specification') }; });
        listFiles();
        status('', false);
      } catch (err) {
        actionFiles = [];
        listFiles();
        status(err.message, true);
      }
      e.target.value = '';
    });

    el('instructionFile').addEventListener('change', async function (e) {
      invalidate();
      try {
        var f = e.target.files && e.target.files[0];
        if (f) {
          var loaded = await readFile(f, false);
          el('instructions').value = redactText(loaded.content);
        }
      } catch (err) { status(err.message, true); }
      e.target.value = '';
    });


    el('btnConvert').addEventListener('click', function () {
      invalidate();
      try {
        ['gptName', 'instructions', 'knowledgeText'].forEach(function (id) { el(id).value = redactText(el(id).value); });
        el('actions').value = redactDocument(el('actions').value, 'Actions specification');
        var knowledge = knowledgeFiles.slice();
        if (el('knowledgeText').value.trim()) knowledge.unshift({ name: 'pasted-knowledge.md', content: el('knowledgeText').value });
        var actions = actionFiles.map(function (f) { return f.content; });
        if (el('actions').value.trim()) actions.unshift(el('actions').value);
        display([convertOne({
          name: el('gptName').value,
          instructions: el('instructions').value,
          knowledge: knowledge,
          actions: actions
        }, pro)]);
      } catch (err) { status(redactText(err.message), true); }
    });

    el('btnBatch').addEventListener('click', function () {
      if (!pro) return;
      invalidate();
      try {
        el('batchInput').value = redactDocument(el('batchInput').value, 'Batch input');
        display(convertBatch(el('batchInput').value));
      } catch (err) { status(redactText(err.message), true); }
    });

    el('batchFile').addEventListener('change', async function (e) {
      if (!pro) return;
      invalidate();
      try {
        var f = e.target.files && e.target.files[0];
        if (f) {
          var loaded = await readFile(f, false);
          el('batchInput').value = redactDocument(loaded.content, 'Batch input');
        }
      } catch (err) { status(err.message, true); }
      e.target.value = '';
    });

    function clear() {
      loadVersion++;
      knowledgeFiles = [];
      actionFiles = [];
      ['gptName', 'instructions', 'knowledgeText', 'actions', 'batchInput'].forEach(function (id) { el(id).value = ''; });
      listFiles();
      invalidate();
      status('', false);
    }
    el('btnClear').addEventListener('click', clear);
    el('btnSample').addEventListener('click', function () {
      clear();
      el('gptName').value = 'Demo Support Assistant';
      el('instructions').value = 'You are a friendly support assistant. Answer using the reference guide, and look up order status when the user provides an order ID.';
      el('knowledgeText').value = '# Demo support guide\n\nSupport hours are Monday to Friday, 09:00–17:00 UTC.';
      el('actions').value = [
        'openapi: 3.1.0',
        'info:',
        '  title: Demo Orders API',
        '  version: 1.0.0',
        'servers:',
        '  - url: https://api.example.invalid',
        'paths:',
        '  /orders/{orderId}:',
        '    get:',
        '      operationId: getOrder',
        '      summary: Get the status of an order',
        '      parameters:',
        '        - name: orderId',
        '          in: path',
        '          required: true',
        '          schema:',
        '            type: string',
        '      responses:',
        "        '200':",
        '          description: Order found',
        'security:',
        '  - bearerAuth: []',
        'components:',
        '  securitySchemes:',
        '    bearerAuth:',
        '      type: http',
        '      scheme: bearer'
      ].join('\n');
      el('btnConvert').click();
    });

    ['gptName', 'instructions', 'knowledgeText', 'actions', 'batchInput'].forEach(function (id) {
      el(id).addEventListener('input', invalidate);
    });
    el('resultSelect').addEventListener('change', showResult);

    function current() { return results[Number(el('resultSelect').value) || 0]; }
    el('btnProject').addEventListener('click', function () {
      var r = current();
      if (r) download('project-instructions.md', r.project, 'text/markdown;charset=utf-8');
    });
    el('btnServer').addEventListener('click', function () {
      var r = current();
      if (r && r.server) download('mcp-server.cjs', r.server, 'text/javascript;charset=utf-8');
    });
    el('btnKnowledge').addEventListener('click', function () {
      var r = current();
      if (!r) return;
      if (!r.knowledge.length) { status('There are no text knowledge files to download.', false); return; }
      if (r.knowledge.length === 1) download(fileName(r.knowledge[0].name), r.knowledge[0].content);
      else download('knowledge.zip', makeZip(bundleFiles([r]).filter(function (f) { return f.name.indexOf('/knowledge/') !== -1; })), 'application/zip');
    });
    el('btnBundle').addEventListener('click', function () {
      if (pro && results.length) download('gptpluginexit-converted.zip', makeZip(bundleFiles(results)), 'application/zip');
    });

    el('btnUnlockPro').addEventListener('click', function () {
      var val = el('unlockCode').value.trim().toUpperCase();
      var prefix = String(cfg.unlockPrefix || 'GPTX-PRO-').toUpperCase();
      if (val.startsWith(prefix) && val.length >= prefix.length + 4) {
        pro = true;
        try { localStorage.setItem('gptx_pro_unlocked_v1', '1'); } catch (_) {}
        updatePro();
      } else {
        el('proStatus').textContent = 'Invalid code format. Expected ' + prefix + 'XXXX.';
      }
    });
    try { if (localStorage.getItem('gptx_pro_unlocked_v1') === '1') pro = true; } catch (_) {}

    el('workspaceType').addEventListener('change', function () {
      var v = el('workspaceType').value;
      el('workspaceInfo').textContent = v === 'extended'
        ? 'FedRAMP workspaces and Enterprise workspaces with an eligible, approved extension retire Custom GPTs on February 28, 2027.'
        : v === 'enterprise'
          ? 'Enterprise administrators can migrate through the ChatGPT Admin plugin until February 28, 2027, regardless of the workspace retirement date. This does not extend the availability of the original GPTs. Without an approved extension, the standard retirement date applies.'
          : 'Standard Custom GPTs retired on December 11, 2026 at 10:00 PT (18:00 UTC). After that date, migration within ChatGPT is available only to customers with an extension.';
    });

    if (el('checkoutLink')) {
      if (cfg.checkoutUrl && !cfg.priceProvisional) el('checkoutLink').href = cfg.checkoutUrl;
      else el('checkoutLink').hidden = true;
    }
    el('affiliateDisclosure').textContent = aff.disclosure || '';
    updatePro();
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
