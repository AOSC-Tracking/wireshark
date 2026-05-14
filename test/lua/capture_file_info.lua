local testlib = require("testlib")
local INIT = "init"
local BASIC = "basic"
local FMT = "format"

testlib.init({ [INIT] = 1, [BASIC] = 7, [FMT] = 5 })

local expect_type = "pcap"
local expect_compression = "none"
local expect_encap = "ether"

for _, a in ipairs({...}) do
    local k, v = a:match("^([^=]+)=(.*)$")
    if k == "expect_type" then expect_type = v end
    if k == "expect_compression" then expect_compression = v end
    if k == "expect_encap" then expect_encap = v end
end

testlib.testing(INIT)
testlib.test(INIT, "nil-before-open", get_capture_file_info() == nil)

local tap = Listener.new()
local checked = false

function tap.packet()
    if checked then return end
    checked = true

    local info = get_capture_file_info()

    testlib.testing(BASIC)
    testlib.test(BASIC, "table",         type(info) == "table")
    testlib.test(BASIC, "path-string",   type(info.path) == "string")
    testlib.test(BASIC, "path-absolute", info.path:sub(1,1) == "/" or info.path:match("^%a:[/\\]") ~= nil)
    testlib.test(BASIC, "is-tempfile",   info.is_tempfile == false)
    testlib.test(BASIC, "unsaved",       info.unsaved_changes == false)
    testlib.test(BASIC, "size-positive", info.size > 0)
    testlib.test(BASIC, "packets",       info.packet_count > 0)

    testlib.testing(FMT)
    testlib.test(FMT, "type",       info.type == expect_type)
    testlib.test(FMT, "type-desc",  type(info.type_description) == "string")
    testlib.test(FMT, "encap",      info.encap == expect_encap)
    testlib.test(FMT, "encap-desc", type(info.encap_description) == "string")
    testlib.test(FMT, "compression", info.compression == expect_compression)
end

function tap.draw()
    testlib.getResults()
end
