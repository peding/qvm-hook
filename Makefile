TARGET := qvm-hook.so

.PHONY: run clean

${TARGET}: src/*.c src/*.h Makefile
	gcc -O3 -o $@ -shared -fpic -Wall src/*.c

clean:
	rm -f ${TARGET}