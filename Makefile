# AECP Makefile — linux-native (tests) / x86_64-w64-mingw32 cross / dist
CC      ?= gcc
CROSS   ?= x86_64-w64-mingw32-gcc-win32
CFLAGS  = -std=c11 -Wall -Wextra -Werror -O2 -Isrc
LDFLAGS ?=
LIBS    = -lm

SRC_UTIL = util/util util/jsonw util/hashes util/redact util/evq util/bdna
SRC_FUZ  = fuzzy/tlsh
SRC_PE   = pe/pe pe/pe_static pe/strings pe/packer pe/dotnet pe/indicators pe/defense pe/disasm
SRC_DEP  = depend/resolve depend/graph
SRC_RULE = rules/rules rules/sigs
SRC_REP  = report/report report/html report/img
SRC_PORT = $(SRC_UTIL) $(SRC_FUZ) $(SRC_PE) $(SRC_DEP) $(SRC_RULE) $(SRC_REP)
SRC_WIN  = dyn/dyn dyn/launcher dyn/agent_host web/web
SRC_CLI  = cli_placeholder
SRC_GUI  = aecp-gui/main

B = build
OL = $(B)/linux
OW = $(B)/win64
OBJS_L = $(patsubst %,$(OL)/%.o,$(SRC_PORT) cli/main cli/diff_cli cli/cluster_cli cli/history_cli)
OBJS_W = $(patsubst %,$(OW)/%.o,$(SRC_PORT) $(SRC_WIN) cli/main cli/monitor_cli cli/serve_cli cli/diff_cli cli/cluster_cli cli/history_cli)

all: linux cross

$(OL)/%.o: src/libaecp/%.c $(wildcard src/libaecp/*/*.h) src/aecp.h | $(OL)
	$(CC) $(CFLAGS) $(CSFLAGS) -c $< -o $@
$(OL)/cli/%.o: src/aecp/%.c | $(OL)
	$(CC) $(CFLAGS) -c $< -o $@
$(OL):
	mkdir -p $(OL) $(OL)/util $(OL)/fuzzy $(OL)/pe $(OL)/depend $(OL)/rules $(OL)/report $(OL)/cli

CAPSTONE_L = third_party/capstone/libcapstone.a
CAPSTONE_W = third_party/capstone/libcapstone-mingw.a
CSFLAGS  = -Ithird_party/capstone

$(OL)/aecp: $(OBJS_L)
	$(CC) $(OBJS_L) $(CAPSTONE_L) $(LIBS) -o $@

linux: $(OL)/aecp

# ---- cross (mingw) ----
$(OW)/%.o: src/libaecp/%.c $(wildcard src/libaecp/*/*.h) src/aecp.h $(OW)/webui_html.h | $(OW)
	$(CROSS) $(CFLAGS) -I$(OW) $(CSFLAGS) -c $< -o $@
$(OW)/cli/%.o: src/aecp/%.c | $(OW)
	$(CROSS) $(CFLAGS) -c $< -o $@
$(OW)/aecp-gui/%.o: src/aecp-gui/%.c | $(OW)
	$(CROSS) $(CFLAGS) -DUNICODE -municode -c $< -o $@
$(OW)/webui_html.h: webui/index.html tools/bin2h.c | $(OW)
	$(CC) -O2 tools/bin2h.c -o $(B)/bin2h
	$(B)/bin2h webui/index.html WEBUI_INDEX_HTML $@
$(OW):
	mkdir -p $(OW) $(OW)/util $(OW)/fuzzy $(OW)/pe $(OW)/depend $(OW)/rules $(OW)/report $(OW)/dyn $(OW)/web $(OW)/cli $(OW)/aecp-gui

# cli sources live in src/aecp; objects at $(OW)/cli/
$(OW)/aecp.exe: $(OBJS_W)
	$(CROSS) $(OBJS_W) $(CAPSTONE_W) -mconsole -o $@ -lws2_32 -liphlpapi -ladvapi32 -lole32 -lshell32 -luuid -luser32 -lgdi32
$(OW)/aecp-gui.exe: $(OW)/aecp-gui/main.o $(OBJS_W)
	$(CROSS) $(OW)/aecp-gui/main.o $(filter-out $(OW)/cli/main.o $(OW)/cli/monitor_cli.o $(OW)/cli/serve_cli.o,$(OBJS_W)) $(CAPSTONE_W) -mwindows -municode -o $@ -lws2_32 -liphlpapi -ladvapi32 -lole32 -lshell32 -luuid -lcomctl32 -ldwmapi -lshlwapi -luser32 -lgdi32

cross: $(OW)/aecp.exe $(OW)/aecp-gui.exe $(OW)/aecp-agent.dll

$(OW)/aecp-agent.dll: src/agent/agent.c src/agent/agent.h src/libaecp/dyn/agent_if.h | $(OW)
	$(CROSS) -std=c11 -shared -O2 -Isrc -Isrc/libaecp/dyn src/agent/agent.c -o $@

# ---- tests ----
$(B)/mkpe: tests/mkpe.c | $(B)
	$(CC) -O2 tests/mkpe.c -o $@

test: $(OL)/aecp $(B)/mkpe
	@bash tests/run.sh $(OL) $(B)

smoke: cross
	@bash tools/wine-smoke.sh $(OW)

dist: cross
	@bash tools/dist.sh $(OW) $(B)

clean:
	rm -rf $(B)

.PHONY: all linux cross test smoke dist clean
