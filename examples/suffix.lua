-- Lets callers name an origin by a hostname with a suffix, such as
-- www.example.com.egress.internal, where they can't use the gateway as an
-- HTTP proxy. This filter removes the suffix before crawl-signer sees the
-- request, so crawl-signer checks, and signs for, www.example.com.
-- docs/guides/take-requests-by-hostname-suffix.md explains the rest.
--
-- Put it before ext_proc in envoy.yaml. The end-to-end test runs it
-- unchanged.

-- Envoy calls the global function envoy_on_request.
-- luacheck: globals envoy_on_request

-- The suffix your wildcard DNS record points at the gateway, in lowercase,
-- with its leading dot.
local suffix = ".egress.internal"

function envoy_on_request(handle)
  local headers = handle:headers()
  local authority = headers:get(":authority")
  if authority == nil then
    return
  end

  -- host[:port]; an IPv6 literal has no suffix to remove.
  local host, port = authority:match("^([^:%[%]]+)(:?%d*)$")
  if host == nil then
    return
  end
  -- A trailing dot after the suffix is the same name.
  local name = host:lower():gsub("%.$", "")
  if #name > #suffix and name:sub(-#suffix) == suffix then
    headers:replace(":authority", host:sub(1, #name - #suffix) .. port)
  end
end
