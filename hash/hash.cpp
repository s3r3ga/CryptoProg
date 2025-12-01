#include <iostream>
#include <cryptopp/hex.h>
#include <cryptopp/files.h>
#include <cryptopp/sha.h>
int main() {
    const char* filename = "original.txt";

    try {
        CryptoPP::SHA1 hash;
        std::string digest;
        // Вычисляем SHA1 хэш файла и преобразуем в HEX
        CryptoPP::FileSource(filename, true,
            new CryptoPP::HashFilter(hash,
                new CryptoPP::HexEncoder(
                    new CryptoPP::StringSink(digest),
                    false
                )
            )
        );
        std::cout << digest << std::endl;
    } catch(const CryptoPP::Exception& e) {
        std::cerr << "Ошибка: " << e.what() << std::endl;
        return 1;
    }
    return 0;
}