# Сборка кросс-компилятором MinGW-w64 (Ubuntu): make x86 / make x64 / make all / make test
FLAGS   = -std=c++14 -Os -Wall -DUNICODE -D_UNICODE -DWINVER=0x0600 -D_WIN32_WINNT=0x0600
# версии в заголовке PE фиксируем на 6.0 — иначе Vista/Server 2008 отказываются грузить exe
VISTA   = -Wl,--major-os-version,6 -Wl,--minor-os-version,0 -Wl,--major-subsystem-version,6 -Wl,--minor-subsystem-version,0
LDFLAGS = -mwindows -static -static-libgcc -static-libstdc++ -s $(VISTA)
LIBS    = -lnetapi32 -lwtsapi32 -lwevtapi -lcomctl32 -lgdi32 -luser32 -ladvapi32 -lcrypt32
SRC     = src/wellknown.cpp src/forcelang.cpp src/main.cpp src/users.cpp src/lang.cpp src/settings.cpp src/events.cpp src/detail.cpp src/created.cpp src/patch.cpp src/apply.cpp src/props.cpp src/hide.cpp src/autologon.cpp src/aldlg.cpp src/newuser.cpp src/runas.cpp src/uilang.cpp

all: x86 x64

x86: build/langhook-x86.dll build/langhook-x64.dll
	mkdir -p build
	i686-w64-mingw32-windres -F pe-i386 src/app.rc build/app_x86.o
	i686-w64-mingw32-g++ $(FLAGS) $(SRC) build/app_x86.o -o build/winuser-auditor-x86.exe $(LDFLAGS) $(LIBS)

x64: build/langhook-x86.dll build/langhook-x64.dll
	mkdir -p build
	x86_64-w64-mingw32-windres src/app.rc build/app_x64.o
	x86_64-w64-mingw32-g++ $(FLAGS) $(SRC) build/app_x64.o -o build/winuser-auditor-x64.exe $(LDFLAGS) $(LIBS)

# DLL-хук для Force EN: без CRT, одна зависимость (kernel32), версии PE тоже 6.0
HOOKDEFS = -DUNICODE -D_UNICODE -DWINVER=0x0600 -D_WIN32_WINNT=0x0600

build/langhook-x86.dll: src/langhook.c
	mkdir -p build
	i686-w64-mingw32-gcc $(HOOKDEFS) -Os -Wall -shared -nostdlib -Wl,--entry,_DllMain@12 \
	    -Wl,--kill-at $(VISTA) -o $@ src/langhook.c -lkernel32

build/langhook-x64.dll: src/langhook.c
	mkdir -p build
	x86_64-w64-mingw32-gcc $(HOOKDEFS) -Os -Wall -shared -nostdlib -Wl,--entry,DllMain \
	    -Wl,--kill-at $(VISTA) -o $@ src/langhook.c -lkernel32

test:
	mkdir -p build
	g++ -std=c++14 -Wall -Wextra tests/test_aliasnames.cpp -o build/test_aliasnames && build/test_aliasnames
	g++ -std=c++14 -Wall -Wextra tests/test_evparse.cpp -o build/test_evparse && build/test_evparse
	g++ -std=c++14 -Wall -Wextra tests/test_patch.cpp src/patch.cpp -o build/test_patch && build/test_patch
	g++ -std=c++14 -Wall -Wextra tests/test_lang.cpp src/lang.cpp -o build/test_lang && build/test_lang

clean:
	rm -rf build
