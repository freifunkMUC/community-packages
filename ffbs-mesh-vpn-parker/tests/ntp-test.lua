-- Test of the upgrade script 907-parker-ntp with a mock uci.
-- Run: lua5.1 tests/ntp-test.lua (from the package directory).

local SCRIPT = "luasrc/lib/gluon/upgrade/907-parker-ntp"

local function run(system)
	local saved = false
	package.loaded['simple-uci'] = {
		cursor = function()
			return {
				get = function(_, conf, section)
					assert(conf == 'system')
					return system[section] and system[section]['.type']
				end,
				set = function(_, conf, section, option, value)
					assert(conf == 'system')
					assert(system[section], 'set on missing section ' .. section)
					system[section][option] = value
				end,
				save = function(_, conf)
					assert(conf == 'system')
					saved = true
				end,
			}
		end,
	}
	assert(loadfile(SCRIPT))()
	return system, saved
end

local failed = 0
local function check(name, cond)
	print((cond and 'PASS ' or 'FAIL ') .. name)
	if not cond then failed = failed + 1 end
end

local s, saved = run({ ntp = { ['.type'] = 'timeserver', server = { 'ntp.example.net' } } })
check('servers from DHCP are off', s.ntp.use_dhcp == false and saved)
check('own servers stay', s.ntp.server[1] == 'ntp.example.net')

s, saved = run({})
check('no ntp section: no change', s.ntp == nil and not saved)

os.exit(failed == 0 and 0 or 1)
