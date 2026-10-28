# embed-directory.cmake -- resources/data/2fa-directory.json -> a C++ source
# holding it as one string (s020, M15 CP3). Split into pieces under 16 KB so
# no compiler meets a too-long literal; joined at compile time.
file(READ "${IN}" body)
string(LENGTH "${body}" n)
set(out "// generated from resources/data/2fa-directory.json -- do not edit\nnamespace samson::passwords {\nextern const char* const kDirectoryJson;\nconst char* const kDirectoryJson =\n")
set(i 0)
while(i LESS n)
    string(SUBSTRING "${body}" ${i} 12000 piece)
    string(APPEND out "R\"SAMSON2FA(${piece})SAMSON2FA\"\n")
    math(EXPR i "${i} + 12000")
endwhile()
string(APPEND out ";\n}\n")
file(WRITE "${OUT}" "${out}")
