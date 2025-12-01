.PHONY: all clean help test

CXX = g++
CXXFLAGS = -O2 -Wall -std=c++11
LDFLAGS = -lcrypto++

all: Cipher

Cipher: Cipher.cpp
	$(CXX) $(CXXFLAGS) Cipher.cpp $(LDFLAGS) -o Cipher
	@echo "Программа 'Cipher' успешно скомпилирована"

clean:
	rm -f Cipher *.enc *.dec test_* *.tmp
	@echo "Очистка выполнена"

help:
	@echo "Использование Makefile:"
	@echo "  make           - скомпилировать программу Cipher"
	@echo "  make clean     - удалить скомпилированные файлы"
	@echo "  make test      - протестировать программу"
	@echo "  make help      - показать эту справку"

