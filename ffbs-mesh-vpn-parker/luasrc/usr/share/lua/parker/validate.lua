-- Checks of the answer of the config service before the node acts on it.

local validate = {}

-- Seconds between two requests to the config service, if the answer
-- carries no usable "retry". The bounds keep a broken value from becoming
-- a tight loop or a node that never asks again.
local RETRY_DEFAULT = 120
local RETRY_MIN = 10
local RETRY_MAX = 3600

local function trim(s)
	return (s:gsub("^%s+", ""):gsub("%s+$", ""))
end

-- The seconds to wait until the next request.
function validate.retry(value)
	if type(value) ~= "number" or value ~= value or value == math.huge or value == -math.huge then
		return RETRY_DEFAULT
	end
	value = math.floor(value)
	if value < RETRY_MIN then
		return RETRY_MIN
	end
	if value > RETRY_MAX then
		return RETRY_MAX
	end
	return value
end

-- Is the answer for our own key? The request travels in the clear, so
-- the signature alone does not tell that nobody has changed the key in it.
-- own_pubkey is the content of /etc/parker/wg-pubkey. Returns true, or
-- false and the reason.
function validate.node_id(conf, own_pubkey)
	if type(own_pubkey) ~= "string" or trim(own_pubkey) == "" then
		return false, "own public key unknown"
	end
	if conf.id ~= trim(own_pubkey) then
		return false, "id does not match our public key"
	end
	return true
end

-- Values that end up in command lines, uci and the files of dnsmasq and
-- uradvd. Each function takes any Lua value and says whether it is a
-- value of that kind and nothing else.

local function is_int(v, min, max)
	return type(v) == "number" and v == math.floor(v) and v >= min and v <= max
end

function validate.is_pubkey(v)
	return type(v) == "string" and #v == 44 and v:match("^[A-Za-z0-9+/]+=$") ~= nil
end

function validate.is_ipv4(v)
	if type(v) ~= "string" then
		return false
	end
	local octets = { v:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$") }
	if #octets ~= 4 then
		return false
	end
	for _, o in ipairs(octets) do
		if #o > 3 or tonumber(o) > 255 then
			return false
		end
	end
	return true
end

local function ipv6_groups(part)
	-- The number of groups in one side of an IPv6 address, or nil.
	if part == "" then
		return 0
	end
	if not part:match("^%x+[%x:]*$") or part:find("::", 1, true) or part:sub(-1) == ":" then
		return nil
	end
	local n = 0
	for g in part:gmatch("[^:]+") do
		if #g > 4 then
			return nil
		end
		n = n + 1
	end
	return n
end

function validate.is_ipv6(v)
	if type(v) ~= "string" or #v < 2 or #v > 39 or v:find("[^%x:]") then
		return false
	end
	local s, e = v:find("::", 1, true)
	if s == nil then
		return ipv6_groups(v) == 8
	end
	if v:find(":::", 1, true) or v:find("::", e, true) then
		return false
	end
	local left, right = ipv6_groups(v:sub(1, s - 1)), ipv6_groups(v:sub(e + 1))
	return left ~= nil and right ~= nil and left + right <= 7
end

local function is_cidr(v, is_addr, max)
	if type(v) ~= "string" then
		return false
	end
	local addr, len = v:match("^([^/]+)/(%d+)$")
	return addr ~= nil and #len <= 3 and is_addr(addr) and tonumber(len) <= max
end

function validate.is_cidr4(v)
	return is_cidr(v, validate.is_ipv4, 32)
end

function validate.is_cidr6(v)
	return is_cidr(v, validate.is_ipv6, 128)
end

-- "v4:port", "[v6]:port" or "hostname:port".
function validate.is_endpoint(v)
	if type(v) ~= "string" or #v > 270 then
		return false
	end
	local host, port = v:match("^%[([%x:]+)%]:(%d+)$")
	if host ~= nil then
		return validate.is_ipv6(host) and #port <= 5 and is_int(tonumber(port), 1, 65535)
	end
	host, port = v:match("^([%w%._%-]+):(%d+)$")
	if host == nil or #port > 5 or not is_int(tonumber(port), 1, 65535) then
		return false
	end
	return #host <= 253 and host:match("^%w") ~= nil and not host:find("..", 1, true)
end

-- Names of sites and pgws: they are also part of file names.
function validate.is_name(v)
	return type(v) == "string" and #v <= 63 and v:match("^[%w_][%w%._%-]*$") ~= nil and not v:find("..", 1, true)
end

-- Remember what is wrong.
local function check(errors, what, ok)
	if not ok then
		table.insert(errors, what)
	end
end

-- A concentrator needs both tunnel addresses, a pgw of a site may lack them.
local function check_peer(errors, what, p, required)
	if type(p) ~= "table" then
		table.insert(errors, what)
		return
	end
	check(errors, what .. ".pubkey", validate.is_pubkey(p.pubkey))
	check(errors, what .. ".endpoint", validate.is_endpoint(p.endpoint))
	check(errors, what .. ".address6", (not required and p.address6 == nil) or validate.is_ipv6(p.address6))
	check(errors, what .. ".address4", (not required and p.address4 == nil) or validate.is_ipv4(p.address4))
end

-- The fields of a (multi-)site config, see parker-sites.lua.
local function check_sites(errors, conf)
	if conf.sites == nil and conf.primary_site == nil then
		return
	end
	if type(conf.sites) ~= "table" or not validate.is_name(conf.primary_site) or conf.sites[conf.primary_site] == nil then
		table.insert(errors, "sites")
		return
	end
	for name, site in pairs(conf.sites) do
		local what = "sites." .. tostring(name)
		if not validate.is_name(name) or type(site) ~= "table" then
			table.insert(errors, what)
		else
			check(errors, what .. ".range6", validate.is_cidr6(site.range6))
			check(errors, what .. ".address6", validate.is_ipv6(site.address6))
			check(errors, what .. ".xlat_range6", site.xlat_range6 == nil or validate.is_cidr6(site.xlat_range6))
			check(errors, what .. ".dns64", site.dns64 == nil or validate.is_ipv6(site.dns64) or validate.is_ipv4(site.dns64))
			check(errors, what .. ".concentrator", is_int(site.concentrator, 0, 999999))
			check(errors, what .. ".pgws", type(site.pgws) == "table")
			for i, pgw in ipairs(type(site.pgws) == "table" and site.pgws or {}) do
				check_peer(errors, what .. ".pgws[" .. i .. "]", pgw, false)
				check(errors, what .. ".pgws[" .. i .. "].name", type(pgw) == "table" and validate.is_name(pgw.name))
			end
		end
	end
end

-- Does the answer of the config service hold nothing but values of the
-- expected kinds? Returns true, or false and the names of the fields that
-- are wrong (no values: they come from the network).
function validate.fields(conf)
	local errors = {}
	check(errors, "id", validate.is_pubkey(conf.id))
	check(errors, "time", is_int(conf.time, 0, 4294967295))
	check(errors, "mtu", is_int(conf.mtu, 576, 9216))
	check(errors, "wg_keepalive", is_int(conf.wg_keepalive, 0, 65535))
	check(errors, "range4", validate.is_cidr4(conf.range4))
	check(errors, "address4", validate.is_ipv4(conf.address4))
	check(errors, "range6", validate.is_cidr6(conf.range6))
	check(errors, "address6", validate.is_ipv6(conf.address6))
	check(errors, "xlat_range6", conf.xlat_range6 == nil or validate.is_cidr6(conf.xlat_range6))
	check(errors, "concentrators", type(conf.concentrators) == "table" and #conf.concentrators > 0)
	for i, conc in ipairs(type(conf.concentrators) == "table" and conf.concentrators or {}) do
		check_peer(errors, "concentrators[" .. i .. "]", conc, true)
		check(errors, "concentrators[" .. i .. "].id", type(conc) == "table" and is_int(conc.id, 0, 999999))
	end
	check_sites(errors, conf)
	if #errors > 0 then
		return false, "invalid " .. table.concat(errors, ", ")
	end
	return true
end

-- Is the answer for us, and valid? See validate.node_id() and fields().
function validate.config(conf, own_pubkey)
	local ok, err = validate.node_id(conf, own_pubkey)
	if not ok then
		return false, err
	end
	return validate.fields(conf)
end

return validate
