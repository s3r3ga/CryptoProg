.PHONY: all clean help

CXX = g++
CXXFLAGS = -O2 -Wall -std=c++11
LDFLAGS = -lcrypto++

all: hash

hash: hash.cpp
	$(CXX) $(CXXFLAGS) hash.cpp $(LDFLAGS) -o hash
	@echo "Программа hash скомпилирована успешно"

clean:
	rm -f hash test*.txt
	@echo "Очистка выполнена"

help:
	@echo "Использование:"
	@echo "  make      - скомпилировать программу"
	@echo "  make clean - удалить программу"
	@echo "  make help  - показать справку"
