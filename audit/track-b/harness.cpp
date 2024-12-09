/*
 * audit/track-b/harness.cpp - fuzz harness for TinyXML2 (Track B).
 *
 * Why this harness exists: TinyXML2's OSS-Fuzz targets only call
 * XMLDocument::Parse(const char*) (NUL-terminated) and LoadFile(). This
 * harness additionally exercises surfaces those targets do not reach:
 *   - Parse(const char*, size_t) with embedded NUL bytes
 *   - COLLAPSE_WHITESPACE mode and processEntities=false
 *   - full tree traversal with typed attribute/text getters
 *     (QueryIntText/QueryDoubleText/QueryBoolText and friends, which run
 *     numeric conversion on attacker-controlled strings)
 *   - XMLPrinter round-trip (compact and pretty) and re-parse
 *   - XMLDocument::DeepCopy into a second document
 *
 * Build (see build.sh): g++/clang++ -fsanitize=address,undefined
 *   harness.cpp tinyxml2.cpp -o track_b_harness
 * With -DTRACK_B_LIBFUZZER and -fsanitize=fuzzer it is a libFuzzer target;
 * otherwise the standalone driver reads length-prefixed inputs from stdin
 * (uint32 little-endian length, then bytes) so a campaign can batch many
 * executions per process, or a single file path from argv[1].
 *
 * Caps keep one input from dominating a campaign: input <= 64 KiB,
 * traversal <= 200k nodes. A crash under ASan/UBSan is a finding to
 * triage, never something this harness tries to hide.
 */
#include "tinyxml2.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

using namespace tinyxml2;

namespace {

constexpr size_t kMaxInput = 64 * 1024;
constexpr size_t kMaxNodes = 200000;

void exercise_element(const XMLElement* el) {
    int iv = 0;
    unsigned uv = 0;
    int64_t i64 = 0;
    uint64_t u64 = 0;
    bool bv = false;
    double dv = 0.0;
    float fv = 0.0f;
    el->QueryIntText(&iv);
    el->QueryUnsignedText(&uv);
    el->QueryInt64Text(&i64);
    el->QueryUnsigned64Text(&u64);
    el->QueryBoolText(&bv);
    el->QueryDoubleText(&dv);
    el->QueryFloatText(&fv);
    (void)el->IntText();
    (void)el->DoubleText();
    (void)el->BoolText();
    (void)el->GetText();
    for (const XMLAttribute* a = el->FirstAttribute(); a; a = a->Next()) {
        (void)a->Name();
        (void)a->Value();
        (void)a->IntValue();
        (void)a->UnsignedValue();
        (void)a->Int64Value();
        (void)a->Unsigned64Value();
        (void)a->BoolValue();
        (void)a->DoubleValue();
        (void)a->FloatValue();
        int q = 0;
        a->QueryIntValue(&q);
        double qd = 0.0;
        a->QueryDoubleValue(&qd);
    }
}

void traverse(const XMLNode* root) {
    // Iterative walk: harness recursion depth must not be input-driven.
    std::vector<const XMLNode*> stack;
    stack.push_back(root);
    size_t seen = 0;
    while (!stack.empty() && seen < kMaxNodes) {
        const XMLNode* node = stack.back();
        stack.pop_back();
        ++seen;
        if (const XMLElement* el = node->ToElement()) exercise_element(el);
        if (const XMLText* t = node->ToText()) {
            (void)t->Value();
            (void)t->CData();
        }
        if (const XMLComment* c = node->ToComment()) (void)c->Value();
        if (const XMLDeclaration* d = node->ToDeclaration()) (void)d->Value();
        if (const XMLUnknown* u = node->ToUnknown()) (void)u->Value();
        for (const XMLNode* child = node->LastChild(); child;
             child = child->PreviousSibling()) {
            stack.push_back(child);
        }
    }
}

void run_one_mode(const char* data, size_t size, bool entities,
                  Whitespace ws) {
    XMLDocument doc(entities, ws);
    if (doc.Parse(data, size) != XML_SUCCESS) return;
    traverse(&doc);

    // Printer round-trip, compact and pretty, then re-parse the output.
    for (bool compact : {true, false}) {
        XMLPrinter printer(nullptr, compact);
        doc.Print(&printer);
        const char* out = printer.CStr();
        if (out && printer.CStrSize() > 0 &&
            printer.CStrSize() <= kMaxInput * 4) {
            XMLDocument again(entities, ws);
            if (again.Parse(out, printer.CStrSize() - 1) == XML_SUCCESS) {
                traverse(&again);
            }
        }
    }

    // DeepCopy into a fresh document and walk the copy.
    XMLDocument copy(entities, ws);
    doc.DeepCopy(&copy);
    traverse(&copy);
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (size == 0 || size > kMaxInput) return 0;
    const char* text = reinterpret_cast<const char*>(data);
    run_one_mode(text, size, true, PRESERVE_WHITESPACE);
    run_one_mode(text, size, true, COLLAPSE_WHITESPACE);
    run_one_mode(text, size, false, PRESERVE_WHITESPACE);
    return 0;
}

#ifndef TRACK_B_LIBFUZZER
int main(int argc, char** argv) {
    if (argc > 1) {  // single file
        FILE* f = std::fopen(argv[1], "rb");
        if (!f) return 2;
        std::string buf;
        char chunk[8192];
        size_t n;
        while ((n = std::fread(chunk, 1, sizeof(chunk), f)) > 0)
            buf.append(chunk, n);
        std::fclose(f);
        return LLVMFuzzerTestOneInput(
            reinterpret_cast<const uint8_t*>(buf.data()), buf.size());
    }
    // Batch mode: uint32-LE length-prefixed inputs on stdin.
    // Prints the count executed so callers can verify accounting.
    uint64_t executed = 0;
    for (;;) {
        uint32_t len = 0;
        if (std::fread(&len, 1, 4, stdin) != 4) break;
        if (len > kMaxInput) return 3;
        std::string buf(len, '\0');
        if (len && std::fread(&buf[0], 1, len, stdin) != len) return 3;
        LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t*>(buf.data()),
                               buf.size());
        ++executed;
    }
    std::printf("executed=%llu\n",
                static_cast<unsigned long long>(executed));
    return 0;
}
#endif
