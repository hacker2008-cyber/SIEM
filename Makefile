CC = gcc
CFLAGS = -Wall -Wextra -O2 -Iinclude -Ithird_party/sqlite
LDFLAGS = -lws2_32 -liphlpapi

SQLITE_OBJ = third_party/sqlite/sqlite3.o
CORE_SRCS = src/main.c src/db.c src/capture.c src/ids_correlator.c src/ips.c src/http_server.c src/web_ui.c src/utils.c
CORE_OBJS = $(CORE_SRCS:.c=.o)

all: sectool.exe traffic_gen.exe

$(SQLITE_OBJ): third_party/sqlite/sqlite3.c
	$(CC) -O2 -w -c $< -o $@

src/%.o: src/%.c include/sectool.h
	$(CC) $(CFLAGS) -c $< -o $@

sectool.exe: $(SQLITE_OBJ) $(CORE_OBJS)
	$(CC) -o $@ $^ $(LDFLAGS)

traffic_gen.exe: tools/traffic_gen.c
	$(CC) -Wall -Wextra -O2 $< -o $@ -lws2_32 -liphlpapi

clean:
	cmd /c "del /Q src\*.o third_party\sqlite\sqlite3.o sectool.exe traffic_gen.exe 2>nul"

distclean: clean
	cmd /c "del /Q sectool.db sectool.db-wal sectool.db-shm 2>nul"

.PHONY: all clean distclean
