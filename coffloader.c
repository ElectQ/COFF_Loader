#include<windows.h>
#include <limits.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include "coffloader.h"
#include "beacon_compatibility.h"


#ifdef DEBUG
#define DEBUG_PRINT(x, ...) printf(x, ##__VA_ARGS__)
#else
#define DEBUG_PRINT(x, ...)
#endif

#if defined(__x86_64__) || defined(_WIN64)
#define PREPENDSYMBOLVALUE "__imp_"
#else
#define PREPENDSYMBOLVALUE "__imp__"
#endif


#define COFFLOADER_RETURN_VAL_IF(expr, val, fmt, ...) if ((expr)) { DEBUG_PRINT(fmt, ##__VA_ARGS__); return val; } //(expr) - 用括号包围避免运算符优先级问题 ;如果没有可变参数，## 会删除前面的逗号，避免语法错误,如果有的化就正常展开

unsigned char* getContents(char* filepath, uint32_t* outsize) {
    FILE *fin = NULL;
    uint32_t fsize = 0;
    size_t readsize = 0;
    unsigned char* buffer = NULL;
    unsigned char* tempbuffer = NULL;

    fin = fopen(filepath, "rb");
    if (fin == NULL) {
        return NULL;
    }
    fseek(fin, 0, SEEK_END);
    fsize = ftell(fin);
    fseek(fin, 0, SEEK_SET);
    tempbuffer = calloc(fsize, 1);
    if (tempbuffer == NULL) {
        fclose(fin);
        return NULL;
    }
    memset(tempbuffer, 0, fsize);
    readsize = fread(tempbuffer, 1, fsize, fin);

    fclose(fin);
    buffer = calloc(readsize, 1);
    if (buffer == NULL) {
        free(tempbuffer);
        return NULL;
    }
    memset(buffer, 0, readsize);
    memcpy(buffer, tempbuffer, readsize - 1);
    free(tempbuffer);
    *outsize = fsize;
    return buffer;
}

static BOOL starts_with(const char* string, const char* substring) {
    return strncmp(string, substring, strlen(substring)) == 0;
}

static bool coff_symbol_is_defined(struct _CoffSymbol *symbol) {
    return symbol->sectionNumber > 0;
}

static bool coff_symbol_is_external(struct _CoffSymbol *symbol) { 
    return symbol->storageClass == IMAGE_SYM_CLASS_EXTERNAL
        || symbol->storageClass == IMAGE_SYM_CLASS_EXTERNAL_DEF;
}

void* process_symbol(char* symbolstring){
    void* functionaddress =NULL;
    char localcopy[1024] = {0};
    char* locallib = NULL;
    char* localfunc =NULL;
#if defined(_WIN32)    
    int tempcounter = 0;
    HMODULE llHandle = NULL;
#endif
        strncpy(localcopy, symbolstring, sizeof(localcopy) - 1); //备份 strtok 函数会在分隔符位置插入 \0 来分割字符串，这会破坏原始字符串：
        if (starts_with(symbolstring, PREPENDSYMBOLVALUE"Beacon") || starts_with(symbolstring, PREPENDSYMBOLVALUE"toWideChar") ||
        starts_with(symbolstring, PREPENDSYMBOLVALUE"GetProcAddress") || starts_with(symbolstring, PREPENDSYMBOLVALUE"LoadLibraryA") ||
        starts_with(symbolstring, PREPENDSYMBOLVALUE"GetModuleHandleA") || starts_with(symbolstring, PREPENDSYMBOLVALUE"FreeLibrary") ||
        starts_with(symbolstring, "__C_specific_handler")) {  //去掉 __imp_ 前缀在 InternalFunctions 数组中查找对应的函数指针
        if(strcmp(symbolstring, "__C_specific_handler") == 0)
        {
            localfunc = symbolstring;
            return InternalFunctions[29][1];
        }
        else
        {
            localfunc = symbolstring + strlen(PREPENDSYMBOLVALUE);  //通过指针偏移来跳过前缀字符串
        }
        DEBUG_PRINT("\t\tInternalFunction: %s\n", localfunc);
        /* TODO: Get internal symbol here and set to functionaddress, then
         * return the pointer to the internal function*/
#if defined(_WIN32)
        for (tempcounter = 0; tempcounter < 30; tempcounter++) {
            if (InternalFunctions[tempcounter][0] != NULL) {
                if (starts_with(localfunc, (char*)(InternalFunctions[tempcounter][0]))) {
                    functionaddress = (void*)InternalFunctions[tempcounter][1];
                    return functionaddress;
                }
            }
        }
#endif
    }
    else if (strncmp(symbolstring, PREPENDSYMBOLVALUE, strlen(PREPENDSYMBOLVALUE)) == 0) {
        DEBUG_PRINT("\t\tYep its an external symbol\n");
        locallib = localcopy + strlen(PREPENDSYMBOLVALUE);
        locallib = strtok(locallib, "$"); //// 第一次调用，以"$"分割，返回"kernel32
        localfunc = strtok(NULL, "$");  //// 第二次调用，返回"CreateFileA@20
        DEBUG_PRINT("\t\tLibrary: %s\n", locallib);
        localfunc = strtok(localfunc, "@"); // 以"@"分割，返回"CreateFileA"
        DEBUG_PRINT("\t\tFunction: %s\n", localfunc);
        /* Resolve the symbols here, and set the functionpointervalue */
#if defined(_WIN32)
        llHandle = LoadLibraryA(locallib);
        DEBUG_PRINT("\t\tHandle: 0x%lx\n", llHandle);
        functionaddress = GetProcAddress(llHandle, localfunc);
        DEBUG_PRINT("\t\tProcAddress: 0x%p\n", functionaddress);
#endif
    }
    else {
      DEBUG_PRINT("Unknown symbol format: %s\n", symbolstring);

    }
    return functionaddress;

}


int RunCoff(char* functionname,unsigned char* coff_data,uint32_t filesize,unsigned char* argumentdata, int argumentSize){
    CoffSection* coff_sect_ptr = NULL;
    CoffReloc* coff_rel_ptr = NULL;
    int retcode =0;
    int counter =0;
    int reloccount =0;
    unsigned int tempcounter = 0;
    char *symbol_name =NULL;

   

    //利用宏定义 进行方法的安全检查
    COFFLOADER_RETURN_VAL_IF(functionname == NULL, 1, "Function name is NULL\n");
    COFFLOADER_RETURN_VAL_IF(coff_data== NULL,1,"Can't execute NULL \n");
    //确保文件至少包含一个完整的COFF头
    COFFLOADER_RETURN_VAL_IF(filesize < sizeof(struct _CoffHeader), 1,"COFF file size too small for a COFF file header\n");  
    //确保符号指针指向位置正确在合理范围内
    struct _CoffHeader* coff_header_ptr = (struct _CoffHeader*)coff_data;
    COFFLOADER_RETURN_VAL_IF(coff_header_ptr->pointerToSymbolTable < sizeof(struct _CoffHeader),1, "COFF symbol table offset is inside the file header\n");
    COFFLOADER_RETURN_VAL_IF(filesize < coff_header_ptr->pointerToSymbolTable, 1,"COFF symbol table offset exceeds file size\n");
    //符号表和字符串表完整性检查
    size_t coff_strtab_index = coff_header_ptr->pointerToSymbolTable + coff_header_ptr->numberOfSymbols * sizeof(struct _CoffSymbol); //符号表紧接在节数据后面 字符串表紧接在符号表后面
    COFFLOADER_RETURN_VAL_IF(filesize < coff_strtab_index, 1, "COFF symbol table exceeds COFF file size\n");  //符号表是否越界
    COFFLOADER_RETURN_VAL_IF(filesize < coff_strtab_index + sizeof(uint32_t), 1,"COFF string table offset exceeds COFF file size\n");  //字符表是否越界  sizeof(uint32_t) 在这里的意义是字符串表大小字段的长度
    uint32_t coff_strtab_size = *(uint32_t*)(coff_data + coff_strtab_index);
    COFFLOADER_RETURN_VAL_IF(filesize < coff_strtab_index + coff_strtab_size, 1,"COFF string table exceeds COFF file size\n"); //不能完整覆盖字符表
    COFFLOADER_RETURN_VAL_IF(filesize != coff_strtab_index + coff_strtab_size, 1,"COFF file contains extraneous data\n");  //确保文件恰好到字符串表结束，没有额外数据
    struct _CoffSymbol *coff_sym_ptr = (struct _CoffSymbol*)(coff_data + coff_header_ptr->pointerToSymbolTable);

    //重定位表安全距离检查

#ifdef _WIN32
    void* funcptrlocation = NULL;
    size_t offsetvalue = 0;
    #if defined(_WIN64) || defined(__x86_64__)
        uint64_t longoffsetvalue = 0;  // 64位Windows才需要
    #endif
#endif
   char* entryfuncname = NULL;
#if defined(_WIN64) || defined(__x86_64__)
    entryfuncname = functionname;  // 64位直接用
#else
    // 32位添加下划线前缀
    size_t name_len = strlen(functionname) + 2; //+2是下划线和字符串结束符号
    entryfuncname = calloc(name_len, 1);
    if (entryfuncname == NULL) {
        return 1;
    }
    sprintf(entryfuncname, "_%s", functionname);  //复制长度
#endif

    //为COFF文件提供异常处理支持 Windows 64位异常处理函数
    HMODULE kern = GetModuleHandleA("kernel32.dll");
    InternalFunctions[29][1] = (unsigned char *) GetProcAddress(kern, "__C_specific_handler");

    char symbol_shortname_buffer[9] = {0};  //在短符号名中添加一个0

#ifdef _WIN32
    /* NOTE: I just picked a size, look to see what is max/normal.  二级指针，指向一个指针数组*/
    char** sectionMapping = NULL; //存储COFF文件节的大小
#ifdef DEBUG
   int *sectionSize = NULL;
#endif
    void(*foo)(char* in, unsigned long datalen);  //调用入口函数格式，需要传递参数指针和参数长度
    void **functionMapping = NULL;  //指向函数指针数组的指针，用作导入地址表 (IAT)，便于后续使用数组遍历方式直接修改内存地址
    int functionMappingCount = 0;  //计数器，跟踪已映射的导入函数数量
    int relocationCount = 0;  //计数器，跟踪重定位处理的数量
#endif

    DEBUG_PRINT("Machine 0x%X\n", coff_header_ptr->machine);
    DEBUG_PRINT("Number of sections: %d\n", coff_header_ptr->numberOfSections);
    DEBUG_PRINT("TimeDateStamp : %X\n", coff_header_ptr->timeDateStamp);
    DEBUG_PRINT("PointerToSymbolTable : 0x%X\n", coff_header_ptr->pointerToSymbolTable);
    DEBUG_PRINT("NumberOfSymbols: %u\n", coff_header_ptr->numberOfSections);
    DEBUG_PRINT("OptionalHeaderSize: %d\n", coff_header_ptr->sizeOfOptionalHeader);
    DEBUG_PRINT("Characteristics: %d\n", coff_header_ptr->characteristics);
    DEBUG_PRINT("\n");


    
    //处理节表  +1是因为COFF文件中的节编号从 1 开始（不是0）
    sectionMapping = (char**)calloc(sizeof(char*)*(coff_header_ptr->numberOfSections+1), 1);

#ifdef DEBUG
    sectionSize = (int*)calloc(sizeof(int)*(coff_header_ptr->numberOfSections+1), 1);
#endif
    if(sectionMapping ==NULL){
        DEBUG_PRINT("Failed to allocate sectionMapping\n");
        goto CleanUp;
    }

    for (counter = 0;  counter <coff_header_ptr->numberOfSections ; counter++)
    {
        coff_sect_ptr = (CoffSection*)(coff_data + sizeof(CoffHeader)+(sizeof(CoffSection)*counter)); //通过偏移获取到指定节表区域指针  
        DEBUG_PRINT("Name:%s\n",coff_sect_ptr->name);
        DEBUG_PRINT("VirtualSize: 0x%X\n",coff_sect_ptr->virtualSize);  //section在内存中的虚拟地址
        DEBUG_PRINT("virtualAddress: 0x%X\n",coff_sect_ptr->virtualAddress);  //section在文件中的原始数据大小
        DEBUG_PRINT("SizeOfRawData: 0x%X\n",coff_sect_ptr->sizeOfRawData);  //section在文件中的原始数据大
        DEBUG_PRINT("PointToRawData: 0x%X\n",coff_sect_ptr->pointerToRawData);  //ection原始数据在文件中的偏
        DEBUG_PRINT("PointToRelactions: 0x%X\n",coff_sect_ptr->pointerToRelocations);  // 重定位表在文件中的偏移
        relocationCount += coff_sect_ptr->numberOfRelocations; //添加需要重定位的数量
        DEBUG_PRINT("Characteristics: %x\n", coff_sect_ptr->characteristics);  //section的特性标志（可读/可写/可执行等）
        
        //todo 其他架构设计
#ifdef _WIN32

        DEBUG_PRINT("Allocating 0x%X bytes\n",coff_sect_ptr->virtualSize);
        sectionMapping[counter] = VirtualAlloc(NULL,coff_sect_ptr->sizeOfRawData,MEM_COMMIT| MEM_RESERVE| MEM_TOP_DOWN ,PAGE_EXECUTE_READWRITE); //分配内存装填节表


#ifdef DEBUG
        sectionSize[counter] = coff_sect_ptr->sizeOfRawData;
#endif
        if(sectionMapping[counter] ==NULL){
            DEBUG_PRINT("Failed to allocae memory\n");\
            goto CleanUp;
        }
        DEBUG_PRINT("Allocated section %d at %p\n",counter,sectionMapping[counter]);
        if(coff_sect_ptr->pointerToRawData !=0){
            memcpy(sectionMapping[counter],coff_data+coff_sect_ptr->pointerToRawData,coff_sect_ptr->sizeOfRawData);//复制节表到内存中
        }else{
            memset(sectionMapping[counter],0,coff_sect_ptr->sizeOfRawData);
            DEBUG_PRINT("Section %d RawData is Null",counter);
        } 
#endif
    }
    DEBUG_PRINT("Total Relocations: %d\n",relocationCount); //整个COFF文件需要重定位的数量

    //为函数分配和设置GOT（全局偏移表），与上面的处理方式相同
    functionMapping = (void **)VirtualAlloc(NULL, relocationCount*sizeof(void*), MEM_COMMIT | MEM_RESERVE | MEM_TOP_DOWN,  PAGE_EXECUTE_READWRITE);
        if (functionMapping == NULL){
        DEBUG_PRINT("Failed to allocate functionMapping\n");
        goto CleanUp;
    }

    //重定位处理
    for (counter  = 0; counter < coff_header_ptr->numberOfSections; counter++)
    {
        DEBUG_PRINT("Doing Relocations of section: %d\n",counter);
        coff_sect_ptr = (CoffSection*)(coff_data + sizeof(CoffHeader)+(sizeof(CoffSection)*counter)); //通过偏移获取到指定节表区域指针  
        coff_rel_ptr = (CoffReloc*)(coff_data + coff_sect_ptr->pointerToRelocations);
        
        //符号名处理
        for ( reloccount = 0; reloccount < coff_sect_ptr->numberOfRelocations; reloccount++)
        {
            DEBUG_PRINT("\t virtualAddress: 0x%X\n",coff_rel_ptr->virtualAddress);  //需要重定位的内存地址
            DEBUG_PRINT("\t symbolTableIndex: 0x%X\n",coff_rel_ptr->symbolTableIndex); //索引
            DEBUG_PRINT("\t type: 0x%X\n",coff_rel_ptr->type); //类型
            //长符号名还是短符号名
            if(coff_sym_ptr[coff_rel_ptr->symbolTableIndex].first.value[0]==0){
                // 字符串表基址 + 偏移量 = 实际符号名字符串地址
                symbol_name = ((char*)(coff_sym_ptr + coff_header_ptr->numberOfSymbols)) + coff_sym_ptr[coff_rel_ptr->symbolTableIndex].first.value[1];
            }else{
                //这里还要讨论一种字符串名恰好为8个字节的情况，需要复制到临时缓冲区以添加 NULL 终止符
                if (coff_sym_ptr[coff_rel_ptr->symbolTableIndex].first.name[7] != '\0'){
                    strncpy_s(
                        symbol_shortname_buffer,
                        sizeof(symbol_shortname_buffer),
                        &coff_sym_ptr[coff_rel_ptr->symbolTableIndex].first.name[0],
                        sizeof(coff_sym_ptr[coff_rel_ptr->symbolTableIndex].first.name)
                    );
                    symbol_name = symbol_shortname_buffer;
                }
                else{
                symbol_name =&coff_sym_ptr[coff_rel_ptr->symbolTableIndex].first.name[0];

                }
            }

            DEBUG_PRINT("\tSymNamePtr: %p\n", symbol_name);  //打印符号名
            DEBUG_PRINT("\tSymName: %s\n", symbol_name);
            DEBUG_PRINT("\tsectionNumber: 0x%X\n", coff_sym_ptr[coff_rel_ptr->symbolTableIndex].sectionNumber);

            //判断符号是内部符号还是外部符号
            if (coff_symbol_is_defined(&coff_sym_ptr[coff_rel_ptr->symbolTableIndex]))
            {

            funcptrlocation = sectionMapping[coff_sym_ptr[coff_rel_ptr->symbolTableIndex].sectionNumber - 1];  //基于1的节号转换为基于0的数组索引
            funcptrlocation = (void *)((char *)funcptrlocation + coff_sym_ptr[coff_rel_ptr->symbolTableIndex].value);  //加上符号在其所在节中的相对偏移量得到地址
            
            }else if (coff_symbol_is_external(&coff_sym_ptr[coff_rel_ptr->symbolTableIndex]) && coff_sym_ptr[coff_rel_ptr->symbolTableIndex].value == 0 ) {
                /* Imported symbol. Resolve it and map it in */
                funcptrlocation = process_symbol(symbol_name);
                if (funcptrlocation == NULL) {
                    DEBUG_PRINT("Failed resolving imported symbol '%s'\n", symbol_name);
                    retcode = 1;
                    goto CleanUp;
                }
                //填入GOT表
                /* Map the imported symbol address to the local import table */
                functionMapping[functionMappingCount] = funcptrlocation;

                /* Get the address of the imported symbol mapped in the local import 
                 * table for the relocation target */
                funcptrlocation = &functionMapping[functionMappingCount];

                /* Increment the number of mapped imported functions */
                functionMappingCount += 1;

            }else{
                 /* Relocation to an undefined symbol */
                DEBUG_PRINT("Relocation %d in section index %d references undefined symbol %s\n", reloccount, counter, symbol_name);
                retcode = 1;
                goto CleanUp;
            }
#ifdef _WIN32
#ifdef _WIN64
            /* type == 1 relocation is the 64-bit VA of the relocation target 绝对地址直接替换就好了 */
            if (coff_rel_ptr->type == IMAGE_REL_AMD64_ADDR64) {  
                memcpy(&longoffsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(uint64_t));
                DEBUG_PRINT("\tReadin longOffsetValue : 0x%llX\n", longoffsetvalue);
                longoffsetvalue += (uint64_t)funcptrlocation;
                DEBUG_PRINT("\tModified longOffsetValue : 0x%llX Base Address: %p\n", longoffsetvalue, funcptrlocation);
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &longoffsetvalue, sizeof(uint64_t));
            }
            /* This is type == 3 relocation code 常用于全局数据或函数指针 目标 = 节基址 + 符号值 + 现有偏移 <br> 新偏移 = 目标 - (当前位置 + 4) <br> （计算一个非RIP相对地址）*/

            else if (coff_rel_ptr->type == IMAGE_REL_AMD64_ADDR32NB) {
                memcpy(&offsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(int32_t));  //获取偏移量
                DEBUG_PRINT("\tReadin OffsetValue : 0x%0X\n", offsetvalue);
                DEBUG_PRINT("\t\tReferenced Section: 0x%X\n", sectionMapping[coff_sym_ptr[coff_rel_ptr->symbolTableIndex].sectionNumber - 1] + offsetvalue); //获取符号所在的节基址，并加上之前读取的现有偏移量来获取绝对地址
                DEBUG_PRINT("\t\tEnd of Relocation Bytes: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4);  
                if (((char*)(sectionMapping[coff_sym_ptr[coff_rel_ptr->symbolTableIndex].sectionNumber - 1] + offsetvalue) - (char*)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4)) > 0xffffffff) {
                    DEBUG_PRINT("Relocations > 4 gigs away, exiting\n");
                    retcode = 1;
                    goto CleanUp;
                }
                offsetvalue = ((char*)(sectionMapping[coff_sym_ptr[coff_rel_ptr->symbolTableIndex].sectionNumber - 1] + offsetvalue) - (char*)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4)); ////将目标绝对地址转换为相对于当前指令下一地址的相对偏移量
                offsetvalue += coff_sym_ptr[coff_rel_ptr->symbolTableIndex].value;  //将符号在其所在节内的**值（value）**累加到偏移量上
                DEBUG_PRINT("\tSetting 0x%p to OffsetValue: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress, offsetvalue);  //复制回去
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &offsetvalue, sizeof(uint32_t));
            }
            /* This is type == 4 relocation code, this is either a relocation to a global  目标 = 导入/全局函数地址<br> 新偏移 = 目标 - (当前位置 + 4) <br> （计算一个RIP相对地址）            // - REL32: 标准相对调用 (+4字节) 32_1 到 REL32_5: 额外偏移1-5字节
             * or imported symbol */
            else if (coff_rel_ptr->type == IMAGE_REL_AMD64_REL32) {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4)) > UINT_MAX) {
                    DEBUG_PRINT("Relocations > 4 gigs away, exiting\n");
                    goto CleanUp;
                }

                offsetvalue += ((size_t)funcptrlocation - ((size_t)sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &offsetvalue, sizeof(uint32_t));
            }
            else if (coff_rel_ptr->type == IMAGE_REL_AMD64_REL32_1) {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 1)) > UINT_MAX) {
                    DEBUG_PRINT("Relocations > 4 gigs away, exiting\n");
                    retcode = 1;
                    goto CleanUp;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 1);
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &offsetvalue, sizeof(uint32_t));
            }

            else if (coff_rel_ptr->type == IMAGE_REL_AMD64_REL32_2) {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 2)) > UINT_MAX) {
                    DEBUG_PRINT("Relocations > 4 gigs away, exiting\n");
                    retcode = 1;
                    goto CleanUp;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 2));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &offsetvalue, sizeof(uint32_t));
            }

            else if (coff_rel_ptr->type == IMAGE_REL_AMD64_REL32_3) {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 3)) > UINT_MAX) {
                    DEBUG_PRINT("Relocations > 4 gigs away, exiting\n");
                    retcode = 1;
                    goto CleanUp;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 3));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &offsetvalue, sizeof(uint32_t));
            }

            else if (coff_rel_ptr->type == IMAGE_REL_AMD64_REL32_4) {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 4)) > UINT_MAX) {
                    DEBUG_PRINT("Relocations > 4 gigs away, exiting\n");
                    retcode = 1;
                    goto CleanUp;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 4));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &offsetvalue, sizeof(uint32_t));
            }
            else if (coff_rel_ptr->type == IMAGE_REL_AMD64_REL32_5) {
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\t\tReadin offset value: 0x%X\n", offsetvalue);

                if (llabs((long long)funcptrlocation - (long long)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 5)) > UINT_MAX) {
                    DEBUG_PRINT("Relocations > 4 gigs away, exiting\n");
                    retcode = 1;
                    goto CleanUp;
                }

                offsetvalue += (size_t)funcptrlocation - ((size_t)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4 + 5));
                DEBUG_PRINT("\t\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &offsetvalue, sizeof(uint32_t));
            }

            else {
                DEBUG_PRINT("No code for relocation type: %d\n", coff_rel_ptr->type);
            }
#else
            /* This is type == IMAGE_REL_I386_DIR32 relocation code */
            if (coff_rel_ptr->type == IMAGE_REL_I386_DIR32){
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\tReadin OffsetValue : 0x%0X\n", offsetvalue);
                offsetvalue = (uint32_t)funcptrlocation + offsetvalue;
                DEBUG_PRINT("\tSetting 0x%p to: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &offsetvalue, sizeof(uint32_t));
            }
            else if (coff_rel_ptr->type == IMAGE_REL_I386_REL32){
                offsetvalue = 0;
                memcpy(&offsetvalue, sectionMapping[counter] + coff_rel_ptr->virtualAddress, sizeof(int32_t));
                DEBUG_PRINT("\tReadin OffsetValue : 0x%0X\n", offsetvalue);
                offsetvalue += (uint32_t)funcptrlocation - (uint32_t)(sectionMapping[counter] + coff_rel_ptr->virtualAddress + 4);
                DEBUG_PRINT("\tSetting 0x%p to relative address: 0x%X\n", sectionMapping[counter] + coff_rel_ptr->virtualAddress, offsetvalue);
                memcpy(sectionMapping[counter] + coff_rel_ptr->virtualAddress, &offsetvalue, sizeof(uint32_t));
            }
#endif //WIN64 statement close
#endif //WIN32 statement close

            DEBUG_PRINT("\tValueNumber: 0x%X\n", coff_sym_ptr[coff_rel_ptr->symbolTableIndex].value);
            DEBUG_PRINT("\tsectionNumber: 0x%X\n", coff_sym_ptr[coff_rel_ptr->symbolTableIndex].sectionNumber);
            coff_rel_ptr += 1;
            DEBUG_PRINT("\n");
        }
        DEBUG_PRINT("\n");
    }

// 输出调试节的内容
#if DEBUG
#ifdef _WIN32
for (tempcounter = 0; tempcounter < coff_header_ptr->numberOfSections; tempcounter++) {
    DEBUG_PRINT("Section: %u\n", tempcounter);
    if (sectionMapping[tempcounter] != NULL) {
        DEBUG_PRINT("\t");
        for (counter = 0; counter < sectionSize[tempcounter]; counter++) {
            DEBUG_PRINT("%02X ", (uint8_t)(sectionMapping[tempcounter][counter]));
        }
        DEBUG_PRINT("\n");
    }
}
#endif
#endif

    DEBUG_PRINT("Symbols:\n");
    for (tempcounter = 0; tempcounter < coff_header_ptr->numberOfSections; tempcounter++) {
        DEBUG_PRINT("\t%s: Section: %d, Value: 0x%X\n", coff_sym_ptr[tempcounter].first.name, coff_sym_ptr[tempcounter].sectionNumber, coff_sym_ptr[tempcounter].value);
        if (strcmp(coff_sym_ptr[tempcounter].first.name, entryfuncname) == 0) {
            DEBUG_PRINT("\t\tFound entry!\n");
#ifdef _WIN32
            /* So for some reason VS 2017 doesn't like this, but char* casting works, so just going to do that */
#ifdef _MSC_VER
            foo = (void(__cdecl*)(char*, unsigned long))(sectionMapping[coff_sym_ptr[tempcounter].SectionNumber - 1] + coff_sym_ptr[tempcounter].Value);
#else
            foo = (void(*)(char *, unsigned long))(sectionMapping[coff_sym_ptr[tempcounter].sectionNumber - 1] + coff_sym_ptr[tempcounter].value);
#endif
            //sectionMapping[coff_sym_ptr[tempcounter].SectionNumber-1][coff_sym_ptr[tempcounter].Value+7] = '\xcc';
            DEBUG_PRINT("Trying to run: %p\n", foo);
            foo((char*)argumentdata, argumentSize);
#endif
        }
    }
    DEBUG_PRINT("Back\n");

//定位入口函数并执行


//todo 只有windows需要手动清理吗
#ifdef _WIN32
  CleanUp:
    if(sectionMapping){
        for (tempcounter  = 0; tempcounter < coff_header_ptr->numberOfSections; tempcounter++)
        {
            if(sectionMapping[tempcounter]){
                VirtualFree(sectionMapping[tempcounter],0,MEM_RELEASE);
            }
            
        }
        free(sectionMapping);
        sectionMapping =NULL;
        
    }
#ifdef DEBUG
    if(sectionSize){
        free(sectionSize);
        sectionSize = NULL;
    }
#endif
    if(functionMapping){
        VirtualFree(functionMapping,0,MEM_RELEASE);
    }
#endif
    if(entryfuncname && entryfuncname !=functionname){  //对照之前对于32位函数添加_新分配的内存，需要释放老内存
        free(entryfuncname);
    }
    DEBUG_PRINT("Returning\n");
    return retcode;

}


int main(int argc,char* argv[]){
    char* coff_data =NULL;

    char* outdata =NULL;
    int  outsize =0;

    uint32_t filesize =0;
    int checkcode =0;
    if (argc<3){
        printf("ERROR:%s go /path/to/object/file\n",argv[0]);
        return 1;
    }
    coff_data = (char*)getContents(argv[2],&filesize);
    if (coff_data ==NULL){
        return 1;
    }
    printf("Get contents COFF file success\n");
    //todo 需要参数传入给COFF文件的处理
    checkcode = RunCoff(argv[1],(unsigned char*)coff_data,filesize,NULL,0);
    if (checkcode == 0){
        printf("Ran/parsed the coff\n");
        outdata = BeaconGetOutputData(&outsize);
        if (outdata !=NULL){
            printf("Outdata Below:\n\n%s\n",outdata);
        }
    }else{
        printf("Failed to run/parse the Coff file\n");
    }
    if(coff_data){
        free(coff_data);
    }
    return 0;
    
}