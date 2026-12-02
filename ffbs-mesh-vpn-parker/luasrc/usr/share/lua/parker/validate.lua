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

return validate
