-- CRASH_CLASS: MODERATE
-- Isolate the first 0xC0108139 call that 289a did not report.
-- Zero-filled struct, mapped pointer in the first qword, one ioctl only.
print("=== PROBE 289b: gc 8139 zero + mapped ===")

local function make_syscall(n)
    local t = {}
    for k, v in pairs(syscall.pipe) do t[k] = v end
    t.syscall_no = n
    setmetatable(t, getmetatable(syscall.pipe))
    return t
end
local function num(v)
    if type(v) == "table" and v.tonumber then return v:tonumber() end
    return tonumber(v) or 0
end
local path = memory.alloc(8)
local s = "/dev/gc"
for i = 1, #s do memory.write_byte(path + i - 1, s:byte(i)) end
memory.write_byte(path + #s, 0)
local fd = num(make_syscall(5)(uint64(path), uint64(2), uint64(0)))
print("open=" .. fd)
if fd > 0xFFFF then return end
local arg = memory.alloc(0x1000)
local target = memory.alloc(0x1000)
for off = 0, 0xFFC, 4 do memory.write_dword(arg + off, 0) end
local ptr = uint64(target)
memory.write_qword(arg, ptr)
local check = memory.read_qword(arg)
print(string.format("ptr=0x%08X%08X check=0x%08X%08X", ptr.h, ptr.l, check.h, check.l))
if check.h ~= ptr.h or check.l ~= ptr.l then return end
print("BEFORE 0xC0108139")
local ok, rv = pcall(function()
    return make_syscall(54)(uint64(fd), uint64(0xC0108139), uint64(arg))
end)
print("AFTER 0xC0108139 ok=" .. tostring(ok) .. " rv=" .. tostring(ok and num(rv) or -999))
make_syscall(6)(uint64(fd))
print("=== PROBE 289b COMPLETE ===")
