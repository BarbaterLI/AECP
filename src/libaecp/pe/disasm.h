/* disasm.h — entry-point disassembly + stack-string static detection (v1.3)
 * Powered by vendored Capstone 5.0.9 (BSD-3, x86/x64 only build). */
#ifndef AECP_DISASM_H
#define AECP_DISASM_H
#include "pe.h"

typedef struct {
    uint64_t addr;        /* VA of instruction */
    char text[96];        /* "mnemonic op_str" */
    unsigned char bytes[16];
    size_t size;
} dis_insn;

typedef struct {
    dis_insn *insns; size_t n;      /* disassembled entry instructions */
    char *call_targets[64];          /* imported API names referenced (matched against IAT) */
    size_t n_call_targets;
    size_t stack_strings;             /* detected stack-string write patterns (S-group) */
    bool api_hashing;                 /* xor-loop over constants followed by indirect call */
} dis_result;

/* disassemble up to max_insn instructions from entry point (file offset) */
dis_result *pe_disasm_entry(const pe_obj *p, size_t max_insn);
void        dis_result_free(dis_result *d);

/* crude stack-string pattern: mov imm64 reg / push imm32 sequences building
 * ascii strings on stack, then push reg (FLOSS "stack strings" class lite). */
void pe_stackstring_scan(const pe_obj *p, dis_result *d, size_t window);
#endif
