/* Exercise Hex-Rays' two views of a scalar: part of a register pair and an address. */
__declspec(dllexport) __declspec(naked) __int64 rounded(float input) {
 __asm push ebp
 __asm mov ebp,esp
 __asm sub esp,16
 __asm fld dword ptr [ebp+8]
 __asm fistp qword ptr [ebp-8]
 __asm mov edx,[ebp+8]
 __asm mov eax,[ebp-8]
 __asm test eax,eax
 __asm jnz adjust
 __asm mov edx,[ebp-4]
 __asm test edx,0x3fffffff
 __asm jz finish
 adjust: __asm test edx,edx
 __asm jns positive
 __asm sub eax,3
 __asm mov edx,[ebp-4]
 __asm sbb edx,0
 __asm jmp finish
 positive: __asm add eax,7
 __asm mov edx,[ebp-4]
 __asm adc edx,0
 finish: __asm leave
 __asm ret
}

#pragma comment(linker, "/export:from_address=@from_address@4")
unsigned __fastcall from_address(unsigned address) {
    return *(const unsigned char *)(address + 2);
}
int _fltused = 0;
