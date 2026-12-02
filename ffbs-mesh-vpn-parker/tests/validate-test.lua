-- Test of parker.validate: the node id and the retry interval of an answer.
-- Run: lua5.1 tests/validate-test.lua (from the package directory).

package.path = "luasrc/usr/share/lua/?.lua;" .. package.path

local validate = require("parker.validate")

local failed = 0
local function check(name, got, want)
	if got ~= want then
		print("FAIL " .. name .. ": got " .. tostring(got) .. ", want " .. tostring(want))
		failed = failed + 1
	end
end

local KEY = "mNi1Ci3wA2ZkYtQ4pC0b4mU9aZ1x5fQ0uJ3e8l7Vq2s="
local OTHER = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

check("own id", validate.node_id({ id = KEY }, KEY .. "\n"), true)
check("wrong id", validate.node_id({ id = OTHER }, KEY .. "\n"), false)
check("no id", validate.node_id({}, KEY .. "\n"), false)
check("no own key", validate.node_id({ id = KEY }, nil), false)
check("empty own key", validate.node_id({ id = KEY }, "\n"), false)

check("retry", validate.retry(120), 120)
check("retry missing", validate.retry(nil), 120)
check("retry string", validate.retry("5; reboot"), 120)
check("retry nan", validate.retry(0 / 0), 120)
check("retry inf", validate.retry(math.huge), 120)
check("retry zero", validate.retry(0), 10)
check("retry negative", validate.retry(-5), 10)
check("retry huge", validate.retry(1e9), 3600)
check("retry fraction", validate.retry(30.7), 30)

if failed > 0 then
	os.exit(1)
end
print("ok")
