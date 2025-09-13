#ifndef _COFFLOADER_H_
#define _COFFLOADER_H_
#include <stdio.h>
#include <stdint.h>


typedef struct _CoffHeader {
    uint16_t    machine;
    uint16_t    numberOfSections;
    uint32_t    timeDateStamp;
    uint32_t    pointerToSymbolTable;  //指向符号表的指针
    uint32_t    numberOfSymbols;
    uint16_t    sizeOfOptionalHeader;
    uint16_t    characteristics;
} CoffHeader;

/* AMD64  should always be here */
#define MACHINETYPE_AMD64 0x8664

#pragma pack(push,1)  //确保结构体布局与COFF文件格式完全匹配 - COFF文件中的结构是紧密排列的，没有填充字节


typedef struct _CoffSection { //节表
    char        name[8];
    uint32_t    virtualSize;  //virtualSize 和 virtualAddress 值在 COFF 文件中始终设置为 0
    uint32_t    virtualAddress;
    uint32_t    sizeOfRawData;
    uint32_t    pointerToRawData;  //问该节中包含数据的偏移量
    uint32_t    pointerToRelocations;
    uint32_t    pointerToLinenumber;
    uint16_t    numberOfRelocations;  //访问与该节链接的 Relocation Table 的偏移量
    uint16_t    numberOfLinenumber;  //该节重定位条目的数量
    uint32_t    characteristics;  //节的性质
} CoffSection;


typedef struct _CoffReloc {  //重定位表
    uint32_t    virtualAddress;  //节开始到要修改地址的第一字节的相对偏移量
    uint32_t    symbolTableIndex;  //符号表索引
    uint16_t    type;   //类型
} CoffReloc;


typedef struct _CoffSymbol {  //符号表
    union {
        char        name[8];//如果符号名超过 8 个字符，这个联合体将存储两个 32 位的值。第一个值是 0，表示名称不在 name 字段中；第二个值是一个偏移量，指向 COFF 文件末尾的字符串表（String Table）。真正的长符号名就存储在这个字符串表中
        uint32_t    value[2];   //存储一个32位偏移量
    } first;
    uint32_t    value;   //如果符号是已定义的（sectionNumber > 0），value 存储该符号在它所在的节中的相对偏移量，如果符号是外部的或未定义的则根据torageClass决定,大部分可能性是0
    uint16_t    sectionNumber;  //标识符号所属的节,如果是0则代表是外部引用，-1表示不可重定位，-2表示调试符号
    uint16_t    type;  //符号类型
    uint8_t        storageClass;  //符号的链接属性和生命周期 是静态符号还是外部符号
    uint8_t        numberOfAuxSymbols;  //辅助符号 为复杂结构提供

} CoffSymbol;

#pragma pack(pop)

/* AMD64 Specific types */
#define IMAGE_REL_AMD64_ABSOLUTE    0x0000
#define IMAGE_REL_AMD64_ADDR64      0x0001
#define IMAGE_REL_AMD64_ADDR32      0x0002
#define IMAGE_REL_AMD64_ADDR32NB    0x0003
/* Most common from the looks of it, just 32-bit relative address from the byte following the relocation */
#define IMAGE_REL_AMD64_REL32       0x0004
/* Second most common, 32-bit address without an image base. Not sure what that means... */
#define IMAGE_REL_AMD64_REL32_1     0x0005
#define IMAGE_REL_AMD64_REL32_2     0x0006
#define IMAGE_REL_AMD64_REL32_3     0x0007
#define IMAGE_REL_AMD64_REL32_4     0x0008
#define IMAGE_REL_AMD64_REL32_5     0x0009
#define IMAGE_REL_AMD64_SECTION     0x000A
#define IMAGE_REL_AMD64_SECREL      0x000B
#define IMAGE_REL_AMD64_SECREL7     0x000C
#define IMAGE_REL_AMD64_TOKEN       0x000D
#define IMAGE_REL_AMD64_SREL32      0x000E
#define IMAGE_REL_AMD64_PAIR        0x000F
#define IMAGE_REL_AMD64_SSPAN32     0x0010

/*i386 Relocation types */

#define IMAGE_REL_I386_ABSOLUTE     0x0000
#define IMAGE_REL_I386_DIR16        0x0001
#define IMAGE_REL_I386_REL16        0x0002
#define IMAGE_REL_I386_DIR32        0x0006
#define IMAGE_REL_I386_DIR32NB      0x0007
#define IMAGE_REL_I386_SEG12        0x0009
#define IMAGE_REL_I386_SECTION      0x000A
#define IMAGE_REL_I386_SECREL       0x000B
#define IMAGE_REL_I386_TOKEN        0x000C
#define IMAGE_REL_I386_SECREL7      0x000D
#define IMAGE_REL_I386_REL32        0x0014

/* Section Characteristic Flags */

#define IMAGE_SCN_MEM_WRITE 0x80000000
#define IMAGE_SCN_MEM_READ 0x40000000
#define IMAGE_SCN_MEM_EXECUTE 0x20000000
#define IMAGE_SCN_ALIGN_16BYTES 0x00500000
#define IMAGE_SCN_MEM_NOT_CACHED 0x04000000
#define IMAGE_SCN_MEM_NOT_PAGED 0x08000000
#define IMAGE_SCN_MEM_SHARED 0x10000000
#define IMAGE_SCN_CNT_CODE 0x00000020
#define IMAGE_SCN_CNT_UNINITIALIZED_DATA 0x00000080
#define IMAGE_SCN_MEM_DISCARDABLE 0x02000000

int RunCoff(char* functionname,unsigned char* coff_data,uint32_t filesize,unsigned char* argumentdata, int argumentSize);


#endif // _COFFLOADER_H_