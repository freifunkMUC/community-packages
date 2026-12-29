-- Test of util.prefer_ipv6() with mock routes.
-- luacheck: globals io
-- Run: lua5.1 tests/prefer-ipv6-test.lua (from the package directory).

package.path = "luasrc/usr/share/lua/?.lua;" .. package.path
package.preload["posix"] = function() return {} end

local routes

local real_popen = io.popen
io.popen = function(cmd)
	assert(cmd == "ip -6 route show table 1", cmd)
	return { read = function() return routes end, close = function() end }
end

local util = require("util")

local UNREACH = "unreachable default dev lo proto static metric 65535 pref medium\n"
local PLAIN = "default via fe80::1 dev br-wan proto static metric 512 pref medium\n"
local FROM = "default from 2001:db8:2::/64 via 2001:db8:2::1 dev wwan0 proto static metric 1024 pref medium\n"

local failed = 0
local function check(name, out, want)
	routes = out
	local got = util.prefer_ipv6()
	local ok = got == want
	print((ok and "PASS " or "FAIL ") .. name .. (ok and "" or (": got " .. tostring(got))))
	if not ok then failed = failed + 1 end
end

check("no route", "", false)
check("only the unreachable route", UNREACH, false)
check("default route", PLAIN .. UNREACH, true)
check("default route on link", "default dev wwan0 proto static metric 2048 pref medium\n" .. UNREACH, true)
check("default route only for a source prefix", FROM .. UNREACH, false)
check("both kinds of default route", FROM .. PLAIN .. UNREACH, true)
check("no default route", "2001:db8:2::1 dev wwan0 proto static metric 1024 pref medium\n", false)

io.popen = real_popen

if failed > 0 then
	print(failed .. " failed")
	os.exit(1)
end
print("all passed")
