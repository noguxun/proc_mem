all: exe

exe: mem_info.c 
	gcc $(CFLAGS) -o mem_info mem_info.c 

clean:
	rm mem_info