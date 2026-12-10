-- CRASH_CLASS: MODERATE
-- Keep the embedded address mapped and vary only the target page contents.
-- This discriminates a content-dependent read from address validity alone.
print("=== PROBE 289d: gc 8139 mapped contents ===")

local function sc(n)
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
local name = "/dev/gc"
for i = 1, #name do memory.write_byte(path + i - 1, name:byte(i)) end
memory.write_byte(path + #name, 0)
local fd = num(sc(5)(uint64(path), uint64(2), uint64(0)))
print("open=" .. fd)
if fd > 0xFFFF then return end

local arg = memory.alloc(0x1000)
local target = memory.alloc(0x1000)
local ptr = uint64(target)
print(string.format("target=0x%08X%08X", ptr.h, ptr.l))

for pass = 1, 2 do
    local pattern = pass == 1 and 0 or 0xA5A5A5A5
    for off = 0, 0xFFC, 4 do
        memory.write_dword(arg + off, 0)
        memory.write_dword(target + off, pattern)
    end
    memory.write_qword(arg, ptr)
    local check = memory.read_qword(arg)
    if check.h ~= ptr.h or check.l ~= ptr.l then
        print("pointer round-trip failed")
        break
    end
    print(string.format("BEFORE pass=%d pattern=0x%08X", pass, pattern))
    local ok, rv = pcall(function()
        return sc(54)(uint64(fd), uint64(0xC0108139), uint64(arg))
    end)
    print("AFTER pass=" .. pass .. " ok=" .. tostring(ok) .. " rv=" .. tostring(ok and num(rv) or -999))
    for off = 0, 0xC, 4 do
        print(string.format("  arg+%X=0x%08X target+%X=0x%08X", off,
            num(memory.read_dword(arg + off)), off, num(memory.read_dword(target + off))))
    end
    if not ok then break end
end
sc(6)(uint64(fd))
print("=== PROBE 289d COMPLETE ===")
