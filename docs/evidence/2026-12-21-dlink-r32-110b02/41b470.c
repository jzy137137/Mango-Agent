/* line: 0, address: 0x41b470 */ __int64 __fastcall sub_41B470(__int64 a1)
/* line: 1 */ {
/* line: 2 */   int v2; // w20
/* line: 3 */   __int64 v3; // x2
/* line: 4 */   __int64 v4; // x20
/* line: 5 */   const char *v5; // x26
/* line: 6 */   const char *v6; // x27
/* line: 7 */   const char *v7; // x28
/* line: 8 */   const char **v8; // x25
/* line: 9 */   const char *v9; // x23
/* line: 10 */   const char *v10; // x19
/* line: 11 */   bool v11; // zf
/* line: 12 */   int v14; // w0
/* line: 13 */   __int64 v15; // x0
/* line: 14 */   int v16; // w0
/* line: 15 */   __int64 v17; // x0
/* line: 16 */   __int64 v18; // x0
/* line: 17 */   FILE *v19; // x0
/* line: 18 */   FILE *v20; // x19
/* line: 19 */   FILE *v21; // x1
/* line: 20 */   const char *v22; // x0
/* line: 21 */   int v23; // w0
/* line: 22 */   __int64 v24; // x0
/* line: 23 */   time_t v25; // x0
/* line: 24 */   __int64 v26; // x0
/* line: 25 */   int v27; // w0
/* line: 26 */   int v28; // w0
/* line: 27 */   int v29; // w0
/* line: 28 */   int v30; // w0
/* line: 29 */   int v31; // w21
/* line: 30 */   int *v32; // x0
/* line: 31 */   int *v33; // x20
/* line: 32 */   char *v34; // x0
/* line: 33 */   char *v35; // x0
/* line: 34 */   const char *v36; // [xsp+60h] [xbp+60h]
/* line: 35 */   __int64 v37[16]; // [xsp+80h] [xbp+80h] BYREF
/* line: 36 */   __int64 v38[16]; // [xsp+100h] [xbp+100h] BYREF
/* line: 37 */   __int64 v39[16]; // [xsp+180h] [xbp+180h] BYREF
/* line: 38 */   char v40[128]; // [xsp+200h] [xbp+200h] BYREF
/* line: 39 */ 
/* line: 40 */   v2 = *(_DWORD *)(a1 + 352);
/* line: 41 */   memset(v37, 0, sizeof(v37));
/* line: 42 */   memset(v38, 0, sizeof(v38));
/* line: 43 */   memset(v39, 0, sizeof(v39));
/* line: 44 */   if ( v2 <= 0 )
/* line: 45 */   {
/* line: 46 */ LABEL_16:
/* line: 47 */     *(_DWORD *)(a1 + 368) = 500;
/* line: 48 */     return 0xFFFFFFFFLL;
/* line: 49 */   }
/* line: 50 */   v3 = *(_QWORD *)(a1 + 360);
/* line: 51 */   v4 = v3 + 0x18 + 16LL * (unsigned int)(v2 - 1);
/* line: 52 */   v5 = 0LL;
/* line: 53 */   v6 = 0LL;
/* line: 54 */   v7 = 0LL;
/* line: 55 */   v8 = (const char **)(v3 + 8);
/* line: 56 */   v36 = 0LL;
/* line: 57 */   v9 = 0LL;
/* line: 58 */   do
/* line: 59 */   {
/* line: 60 */     while ( 1 )
/* line: 61 */     {
/* line: 62 */       v10 = *(v8 - 1);
/* line: 63 */       if ( strcmp(v10, "rd") )
/* line: 64 */         break;
/* line: 65 */       v9 = *v8;
/* line: 66 */ LABEL_4:
/* line: 67 */       v8 += 2;
/* line: 68 */       if ( (const char **)v4 == v8 )
/* line: 69 */         goto LABEL_8;
/* line: 70 */     }
/* line: 71 */     if ( strcmp(v10, "rd2") )
/* line: 72 */     {
/* line: 73 */       if ( !strcmp(v10, "query_type") )
/* line: 74 */       {
/* line: 75 */         v6 = *v8;
/* line: 76 */       }
/* line: 77 */       else if ( !strcmp(v10, "fpath") )
/* line: 78 */       {
/* line: 79 */         v5 = *v8;
/* line: 80 */       }
/* line: 81 */       else if ( !strcmp(v10, "fcontent") )
/* line: 82 */       {
/* line: 83 */         v36 = *v8;
/* line: 84 */       }
/* line: 85 */       goto LABEL_4;
/* line: 86 */     }
/* line: 87 */     v7 = *v8;
/* line: 88 */     v8 += 2;
/* line: 89 */   }
/* line: 90 */   while ( (const char **)v4 != v8 );
/* line: 91 */ LABEL_8:
/* line: 92 */   if ( v5 )
/* line: 93 */     v11 = v9 == 0LL;
/* line: 94 */   else
/* line: 95 */     v11 = 1;
/* line: 96 */   if ( v11 || v6 == 0LL )
/* line: 97 */     goto LABEL_16;
/* line: 98 */   sprintf((char *)v37, "%s%s", "/tmp/jffs2/self_ui/", v5);
/* line: 99 */   sprintf((char *)v39, "%s%s", "/tmp/www3/", v5);
/* line: 100 */   sprintf((char *)v38, "%s%s%s", "/tmp/jffs2/ori_ui/", "ori_", v5);
/* line: 101 */   if ( !strcmp(v6, "edit") )
/* line: 102 */   {
/* line: 103 */     v17 = syscall(178LL);
/* line: 104 */     _exec_cmd(
/* line: 105 */       v17,
/* line: 106 */       "ws-flupl/ws_flupl.c",
/* line: 107 */       "writeSelfDefinedFile",
/* line: 108 */       221LL,
/* line: 109 */       "test -d %s || mkdir -p %s",
/* line: 110 */       "/tmp/jffs2/self_ui/",
/* line: 111 */       "/tmp/jffs2/self_ui/");
/* line: 112 */     v18 = syscall(178LL);
/* line: 113 */     _exec_cmd(
/* line: 114 */       v18,
/* line: 115 */       "ws-flupl/ws_flupl.c",
/* line: 116 */       "writeSelfDefinedFile",
/* line: 117 */       223LL,
/* line: 118 */       "test -d %s || mkdir -p %s",
/* line: 119 */       "/tmp/jffs2/ori_ui/",
/* line: 120 */       "/tmp/jffs2/ori_ui/");
/* line: 121 */     v19 = fopen((const char *)v37, "w");
/* line: 122 */     v20 = v19;
/* line: 123 */     if ( v19 )
/* line: 124 */     {
/* line: 125 */       v21 = v19;
/* line: 126 */       v22 = "";
/* line: 127 */       if ( v36 )
/* line: 128 */         v22 = v36;
/* line: 129 */       fputs(v22, v21);
/* line: 130 */       fclose(v20);
/* line: 131 */       v23 = fileno((FILE *)_bss_start);
/* line: 132 */       if ( isatty(v23) )
/* line: 133 */         printf("Self-defined UI: Finished writing file: %s\n", (const char *)v37);
/* line: 134 */       syslog(14, "Self-defined UI: Finished writing file: %s\n", (const char *)v37);
/* line: 135 */       sub_419560(v5);
/* line: 136 */       v24 = syscall(178LL);
/* line: 137 */       _exec_cmd(
/* line: 138 */         v24,
/* line: 139 */         "ws-flupl/ws_flupl.c",
/* line: 140 */         "writeSelfDefinedFile",
/* line: 141 */         239LL,
/* line: 142 */         "cp %s %s",
/* line: 143 */         (const char *)v37,
/* line: 144 */         (const char *)v39);
/* line: 145 */       write_csman_int(
/* line: 146 */         *(unsigned int *)((char *)&g_csman_fd + _ReadStatusReg(ARM64_SYSREG(3, 3, 0xD, 0, 2))),
/* line: 147 */         2148860160LL,
/* line: 148 */         1LL);
/* line: 149 */       v25 = time(0uLL);
/* line: 150 */       sub_4194C0(v5, v25);
/* line: 151 */     }
/* line: 152 */     else
/* line: 153 */     {
/* line: 154 */       v30 = fileno((FILE *)_bss_start);
/* line: 155 */       v31 = isatty(v30);
/* line: 156 */       v32 = __errno_location();
/* line: 157 */       v33 = v32;
/* line: 158 */       if ( v31 )
/* line: 159 */       {
/* line: 160 */         v34 = strerror(*v32);
/* line: 161 */         printf("Self-defined UI: Fail to open %s, error code(%d:%s)\n", (const char *)v37, 228LL, v34);
/* line: 162 */       }
/* line: 163 */       v35 = strerror(*v33);
/* line: 164 */       syslog(11, "Self-defined UI: Fail to open %s, error code(%d:%s)\n", (const char *)v37, 228LL, v35);
/* line: 165 */       if ( v7 )
/* line: 166 */         v9 = v7;
/* line: 167 */     }
/* line: 168 */   }
/* line: 169 */   else if ( !strcmp(v6, "reset") )
/* line: 170 */   {
/* line: 171 */     snprintf(v40, 0x80uLL, "%s%s%s", "/tmp/www3/", "ori_", v5);
/* line: 172 */     if ( access(v40, 0) )
/* line: 173 */     {
/* line: 174 */       v14 = fileno((FILE *)_bss_start);
/* line: 175 */       if ( isatty(v14) )
/* line: 176 */         printf("Self-defined UI: Cannot reset because %s isn't exist!\n", v40);
/* line: 177 */       syslog(11, "Self-defined UI: Cannot reset because %s isn't exist!\n", v40);
/* line: 178 */     }
/* line: 179 */     else
/* line: 180 */     {
/* line: 181 */       v26 = syscall(178LL);
/* line: 182 */       _exec_cmd(v26, "ws-flupl/ws_flupl.c", "writeSelfDefinedFile", 250LL, "cp %s %s", v40, (const char *)v39);
/* line: 183 */       v27 = fileno((FILE *)_bss_start);
/* line: 184 */       if ( isatty(v27) )
/* line: 185 */         printf("Self-defined UI: Copy default file from %s to %s\n", v40, (const char *)v39);
/* line: 186 */       syslog(14, "Self-defined UI: Copy default file from %s to %s\n", v40, (const char *)v39);
/* line: 187 */     }
/* line: 188 */     if ( access((const char *)v37, 0) )
/* line: 189 */     {
/* line: 190 */       v29 = fileno((FILE *)_bss_start);
/* line: 191 */       if ( isatty(v29) )
/* line: 192 */         printf("Cannot reset %s because the file isn't exist!\n", (const char *)v37);
/* line: 193 */       syslog(11, "Cannot reset %s because the file isn't exist!\n", (const char *)v37);
/* line: 194 */       if ( v7 )
/* line: 195 */         v9 = v7;
/* line: 196 */     }
/* line: 197 */     else
/* line: 198 */     {
/* line: 199 */       remove((const char *)v37);
/* line: 200 */       v15 = syscall(178LL);
/* line: 201 */       _exec_cmd(
/* line: 202 */         v15,
/* line: 203 */         "ws-flupl/ws_flupl.c",
/* line: 204 */         "writeSelfDefinedFile",
/* line: 205 */         260LL,
/* line: 206 */         "test -f %s && rm -f %s",
/* line: 207 */         (const char *)v38,
/* line: 208 */         (const char *)v38);
/* line: 209 */       write_csman_int(
/* line: 210 */         *(unsigned int *)((char *)&g_csman_fd + _ReadStatusReg(ARM64_SYSREG(3, 3, 0xD, 0, 2))),
/* line: 211 */         2148860160LL,
/* line: 212 */         1LL);
/* line: 213 */       sub_4194C0(v5, 0LL);
/* line: 214 */       v16 = fileno((FILE *)_bss_start);
/* line: 215 */       if ( isatty(v16) )
/* line: 216 */         printf("Reset %s successfully!\n", v5);
/* line: 217 */       syslog(14, "Reset %s successfully!\n", v5);
/* line: 218 */     }
/* line: 219 */   }
/* line: 220 */   else if ( !strcmp(v6, "usbupl") )
/* line: 221 */   {
/* line: 222 */     v28 = fileno((FILE *)_bss_start);
/* line: 223 */     if ( isatty(v28) )
/* line: 224 */       printf("Upload %s from USB!\n", v5);
/* line: 225 */     syslog(14, "Upload %s from USB!\n", v5);
/* line: 226 */     sub_419740(v5);
/* line: 227 */   }
/* line: 228 */   *(_DWORD *)(a1 + 368) = 303;
/* line: 229 */   snprintf((char *)(a1 + 0x1D9), 0x200uLL, "%s", v9);
/* line: 230 */   return 0xFFFFFFFFLL;
/* line: 231 */ }