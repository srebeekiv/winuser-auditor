# Сборка кросс-компилятором MinGW-w64 (Ubuntu): make x86 / make x64 / make all / make test
FLAGS   = -std=c++14 -Os -Wall -DUNICODE -D_UNICODE -DWINVER=0x0600 -D_WIN32_WINNT=0x0600
LDFLAGS = -mwindows -static -static-libgcc -static-libstdc++ -s
LIBS    = -lnetapi32 -lwtsapi32 -lwevtapi -lcomctl32 -lgdi32 -luser32 -ladvapi32
SRC     = src/main.cpp src/users.cpp src/lang.cpp src/settings.cpp src/events.cpp src/detail.cpp

all: x86 x64

x86:
	mkdir -p build
	i686-w64-mingw32-windres -F pe-i386 src/app.rc build/app_x86.o
	i686-w64-mingw32-g++ $(FLAGS) $(SRC) build/app_x86.o -o build/winuser-auditor-x86.exe $(LDFLAGS) $(LIBS)

x64:
	mkdir -p build
	x86_64-w64-mingw32-windres src/app.rc build/app_x64.o
	x86_64-w64-mingw32-g++ $(FLAGS) $(SRC) build/app_x64.o -o build/winuser-auditor-x64.exe $(LDFLAGS) $(LIBS)

test:
	mkdir -p build
	g++ -std=c++14 -Wall -Wextra tests/test_evparse.cpp -o build/test_evparse && build/test_evparse

clean:
	rm -rf build
