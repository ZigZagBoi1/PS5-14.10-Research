-- CRASH_CLASS: MODERATE
-- Corrective retest of 283a: pass an actual second-page address in buffer[0].
-- Only commands whose ioctl argument is at least eight bytes are included.

print("=== PROBE 288a: gc embedded pointer retest ===")

local function to_num(v)
    if type(v) == "table" and v.tonumber then return v:tonumber() end
    return tonumber(v) or 0
end
local function make_syscall(num)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    t.syscall_no = num
    setmetatable(t, getmetatable(syscall.pipe))
    return t
end
local function signed(v)
    if type(v) == "table" and v.h == 0xFFFFFFFF and v.l == 0xFFFFFFFF then return -1 end
    return to_num(v)
end
local function write_string(s)
    local p = memory.alloc(#s + 1)
    for i = 1, #s do memory.write_byte(p + i - 1, s:byte(i)) end
    memory.write_byte(p + #s, 0)
    return p
end
local function fill(p, value)
    for off = 0, 0xFFC, 4 do memory.write_dword(p + off, value) end
end
local function count_changed(p, expected)
    local count = 0
    for off = 0, 0xFFC, 4 do
        if to_num(memory.read_dword(p + off)) ~= expected then count = count + 1 end
    end
    return count
end

local open = make_syscall(5)
local close = make_syscall(6)
local ioctl = make_syscall(54)
local fd = signed(open(uint64(write_string("/dev/gc")), uint64(2), uint64(0)))
print("open=" .. fd)
if fd < 0 then return end

local arg = memory.alloc(0x1000)
local target = memory.alloc(0x1000)
local target_address = uint64(target)
print("target=" .. tostring(target_address))

local commands = {
    0x40088137, 0xC0088101, 0xC0088111, 0xC008811B, 0xC0088133,
    0xC010810B, 0xC0108120, 0xC0108139,
    0xC0188132, 0xC0288130, 0xC030811E, 0xC0488131,
}

for _, cmd in ipairs(commands) do
    fill(arg, 0xAAAAAAAA)
    fill(target, 0x55555555)
    memory.write_qword(arg, target_address)
    local stored = memory.read_qword(arg)
    local pointer_ok = stored.h == target_address.h and stored.l == target_address.l
    if not pointer_ok then
        print("pointer round-trip failed; stopping")
        break
    end
    local ok, rv = pcall(function() return ioctl(uint64(fd), uint64(cmd), uint64(arg)) end)
    local changed = count_changed(target, 0x55555555)
    print(string.format("cmd=0x%08X call=%s rv=%d target_changed=%d", cmd,
        tostring(ok), ok and signed(rv) or -999, changed))
    if changed > 0 then
        for off = 0, 0x3C, 4 do
            print(string.format("  target+%02X=0x%08X", off,
                to_num(memory.read_dword(target + off))))
        end
        break
    end
end

close(uint64(fd))
print("=== PROBE 288a COMPLETE ===")
