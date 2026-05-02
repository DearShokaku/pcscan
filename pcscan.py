#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
局域网存活主机扫描工具
基于Python+Tkinter实现
"""

import os
import tkinter as tk
from tkinter import ttk, messagebox
import socket
import struct
import subprocess
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import re
import time
from typing import List, Dict, Optional, Tuple


class NetworkUtils:
    """网络工具类"""
    
    @staticmethod
    def get_local_ip() -> str:
        """获取本机IP地址"""
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except Exception:
            return "127.0.0.1"
    
    @staticmethod
    def get_subnet_mask() -> str:
        """获取子网掩码"""
        try:
            subprocess_startup_info = subprocess.STARTUPINFO()
            subprocess_startup_info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            subprocess_startup_info.wShowWindow = subprocess.SW_HIDE
            
            result = subprocess.run(
                ["ipconfig"],
                capture_output=True,
                text=True,
                encoding='gbk',
                startupinfo=subprocess_startup_info
            )
            output = result.stdout
            
            patterns = [
                r'子网掩码[^\d]*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})',
                r'Subnet Mask[^\d]*(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})'
            ]
            
            for pattern in patterns:
                matches = re.findall(pattern, output)
                for mask in matches:
                    if mask != "255.255.255.255" and mask != "0.0.0.0":
                        return mask
            
            return "255.255.255.0"
        except Exception:
            return "255.255.255.0"
    
    @staticmethod
    def calculate_network(ip: str, mask: str) -> Tuple[str, List[str]]:
        """计算网络段，返回网络地址和所有主机地址列表"""
        try:
            network = ipaddress.IPv4Network(f"{ip}/{mask}", strict=False)
            network_address = str(network.network_address)
            host_ips = [str(host) for host in network.hosts()]
            return network_address, host_ips
        except Exception:
            return ip, [ip]
    
    @staticmethod
    def ping_ip(ip: str, timeout: int = 2) -> Tuple[str, bool, float]:
        """Ping指定IP地址，返回(IP, 是否存活, 延迟时间ms)"""
        try:
            subprocess_startup_info = subprocess.STARTUPINFO()
            subprocess_startup_info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            subprocess_startup_info.wShowWindow = subprocess.SW_HIDE
            
            start_time = time.time()
            
            result = subprocess.run(
                ["ping", "-n", "1", "-w", str(timeout * 1000), ip],
                capture_output=True,
                text=True,
                encoding='gbk',
                startupinfo=subprocess_startup_info
            )
            
            elapsed = (time.time() - start_time) * 1000
            
            output = result.stdout
            if "TTL=" in output or "ttl=" in output:
                time_match = re.search(r'时间[=<](\d+)ms|time[=<](\d+)ms', output, re.IGNORECASE)
                if time_match:
                    actual_time = float(time_match.group(1) or time_match.group(2) or elapsed)
                    return ip, True, actual_time
                return ip, True, elapsed
            return ip, False, 0
        except Exception:
            return ip, False, 0
    
    @staticmethod
    def get_mac_address(ip: str) -> str:
        """获取指定IP的MAC地址"""
        try:
            subprocess_startup_info = subprocess.STARTUPINFO()
            subprocess_startup_info.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            subprocess_startup_info.wShowWindow = subprocess.SW_HIDE
            
            result = subprocess.run(
                ["arp", "-a", ip],
                capture_output=True,
                text=True,
                encoding='gbk',
                startupinfo=subprocess_startup_info
            )
            
            output = result.stdout
            
            mac_patterns = [
                r'([0-9A-Fa-f]{2}[-:]){5}[0-9A-Fa-f]{2}',
                r'([0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4}'
            ]
            
            for pattern in mac_patterns:
                match = re.search(pattern, output)
                if match:
                    mac = match.group(0).replace('-', ':').replace('.', ':')
                    return mac.upper()
            
            return "未知"
        except Exception:
            return "未知"


class PCScanApp:
    """局域网扫描工具主应用类"""
    
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("局域网存活主机扫描工具")
        self.root.geometry("900x700")
        self.root.minsize(850, 600)
        self.root.resizable(True, True)
        
        self._setup_styles()
        
        self.network_utils = NetworkUtils()
        self.scanning = False
        self.scan_thread = None
        
        self._setup_ui()
        self._load_network_info()
    
    def _setup_styles(self):
        """设置界面样式和字体大小"""
        style = ttk.Style()
        
        default_font_size = 11
        tree_font_size = 10
        
        style.configure('.', font=('Microsoft YaHei UI', default_font_size))
        
        style.configure('TLabel', font=('Microsoft YaHei UI', default_font_size))
        style.configure('TButton', font=('Microsoft YaHei UI', default_font_size))
        style.configure('TEntry', font=('Microsoft YaHei UI', default_font_size))
        style.configure('TSpinbox', font=('Microsoft YaHei UI', default_font_size))
        style.configure('TFrame', font=('Microsoft YaHei UI', default_font_size))
        style.configure('TLabelFrame', font=('Microsoft YaHei UI', default_font_size, 'bold'))
        style.configure('TProgressbar', font=('Microsoft YaHei UI', default_font_size))
        
        style.configure('Treeview', 
                       font=('Microsoft YaHei UI', tree_font_size),
                       rowheight=32)
        style.configure('Treeview.Heading', 
                       font=('Microsoft YaHei UI', default_font_size, 'bold'))
    
    def _setup_ui(self):
        """设置用户界面"""
        main_frame = ttk.Frame(self.root, padding="15")
        main_frame.pack(fill=tk.BOTH, expand=True)
        
        info_frame = ttk.LabelFrame(main_frame, text="网络信息", padding="15")
        info_frame.pack(fill=tk.X, pady=(0, 15))
        
        ip_frame = ttk.Frame(info_frame)
        ip_frame.pack(fill=tk.X)
        
        ttk.Label(ip_frame, text="本机IP地址:").pack(side=tk.LEFT, padx=(0, 8))
        self.local_ip_var = tk.StringVar()
        self.local_ip_entry = ttk.Entry(ip_frame, textvariable=self.local_ip_var, width=18, state='readonly', 
                                         font=('Microsoft YaHei UI', 11))
        self.local_ip_entry.pack(side=tk.LEFT, padx=(0, 30))
        
        ttk.Label(ip_frame, text="子网掩码:").pack(side=tk.LEFT, padx=(0, 8))
        self.subnet_mask_var = tk.StringVar()
        self.subnet_mask_entry = ttk.Entry(ip_frame, textvariable=self.subnet_mask_var, width=18, state='readonly',
                                            font=('Microsoft YaHei UI', 11))
        self.subnet_mask_entry.pack(side=tk.LEFT, padx=(0, 30))
        
        ttk.Label(ip_frame, text="网络段:").pack(side=tk.LEFT, padx=(0, 8))
        self.network_var = tk.StringVar()
        self.network_entry = ttk.Entry(ip_frame, textvariable=self.network_var, width=18, state='readonly',
                                       font=('Microsoft YaHei UI', 11))
        self.network_entry.pack(side=tk.LEFT)
        
        control_frame = ttk.LabelFrame(main_frame, text="扫描控制", padding="15")
        control_frame.pack(fill=tk.X, pady=(0, 15))
        
        control_frame.columnconfigure(0, weight=0)
        control_frame.columnconfigure(1, weight=0)
        control_frame.columnconfigure(2, weight=0)
        control_frame.columnconfigure(3, weight=1)
        control_frame.columnconfigure(4, weight=0)
        
        button_row_frame = ttk.Frame(control_frame)
        button_row_frame.pack(fill=tk.X, pady=(0, 10))
        
        self.scan_button = ttk.Button(button_row_frame, text="一键扫描", command=self._start_scan, width=12)
        self.scan_button.pack(side=tk.LEFT, padx=(0, 15))
        
        self.stop_button = ttk.Button(button_row_frame, text="停止扫描", command=self._stop_scan, state=tk.DISABLED, width=12)
        self.stop_button.pack(side=tk.LEFT, padx=(0, 30))
        
        ttk.Label(button_row_frame, text="并发线程数:").pack(side=tk.LEFT, padx=(0, 8))
        self.thread_count_var = tk.StringVar(value="50")
        self.thread_spinbox = ttk.Spinbox(button_row_frame, from_=10, to=200, increment=10, 
                                             textvariable=self.thread_count_var, width=10,
                                             font=('Microsoft YaHei UI', 11))
        self.thread_spinbox.pack(side=tk.LEFT)
        
        progress_row_frame = ttk.Frame(control_frame)
        progress_row_frame.pack(fill=tk.X)
        
        ttk.Label(progress_row_frame, text="扫描进度:").pack(side=tk.LEFT, padx=(0, 10))
        
        self.progress_var = tk.DoubleVar()
        self.progress_bar = ttk.Progressbar(progress_row_frame, variable=self.progress_var, maximum=100, length=400)
        self.progress_bar.pack(side=tk.LEFT, padx=(0, 20), fill=tk.X, expand=True)
        
        self.status_var = tk.StringVar(value="就绪")
        self.status_label = ttk.Label(progress_row_frame, textvariable=self.status_var, 
                                       font=('Microsoft YaHei UI', 10, 'bold'))
        self.status_label.pack(side=tk.RIGHT)
        
        result_frame = ttk.LabelFrame(main_frame, text="扫描结果", padding="10")
        result_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 15))
        
        columns = ("ip", "mac", "delay", "status")
        self.result_tree = ttk.Treeview(result_frame, columns=columns, show="headings", height=18)
        
        self.result_tree.heading("ip", text="IP地址")
        self.result_tree.heading("mac", text="MAC地址")
        self.result_tree.heading("delay", text="响应延迟(ms)")
        self.result_tree.heading("status", text="状态")
        
        self.result_tree.column("ip", width=180, minwidth=150, anchor=tk.W)
        self.result_tree.column("mac", width=180, minwidth=150, anchor=tk.W)
        self.result_tree.column("delay", width=140, minwidth=100, anchor=tk.CENTER)
        self.result_tree.column("status", width=100, minwidth=80, anchor=tk.CENTER)
        
        scrollbar_y = ttk.Scrollbar(result_frame, orient=tk.VERTICAL, command=self.result_tree.yview)
        self.result_tree.configure(yscrollcommand=scrollbar_y.set)
        
        self.result_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar_y.pack(side=tk.RIGHT, fill=tk.Y)
        
        bottom_frame = ttk.Frame(main_frame)
        bottom_frame.pack(fill=tk.X)
        
        self.result_count_var = tk.StringVar(value="扫描结果: 0 台主机在线")
        count_label = ttk.Label(bottom_frame, textvariable=self.result_count_var, 
                                font=('Microsoft YaHei UI', 11, 'bold'))
        count_label.pack(side=tk.LEFT)
        
        button_frame = ttk.Frame(bottom_frame)
        button_frame.pack(side=tk.RIGHT)
        
        self.clear_button = ttk.Button(button_frame, text="清空列表", command=self._clear_results, width=12)
        self.clear_button.pack(side=tk.LEFT, padx=(0, 15))
        
        self.export_button = ttk.Button(button_frame, text="导出结果", command=self._export_results, width=12)
        self.export_button.pack(side=tk.LEFT)
    
    def _load_network_info(self):
        """加载网络信息"""
        try:
            local_ip = self.network_utils.get_local_ip()
            subnet_mask = self.network_utils.get_subnet_mask()
            network_address, _ = self.network_utils.calculate_network(local_ip, subnet_mask)
            
            self.local_ip_var.set(local_ip)
            self.subnet_mask_var.set(subnet_mask)
            self.network_var.set(network_address)
        except Exception as e:
            messagebox.showerror("错误", f"获取网络信息失败: {str(e)}")
    
    def _start_scan(self):
        """开始扫描"""
        if self.scanning:
            return
        
        self.scanning = True
        self.scan_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        self._clear_results()
        
        self.scan_thread = threading.Thread(target=self._scan_network, daemon=True)
        self.scan_thread.start()
    
    def _stop_scan(self):
        """停止扫描"""
        self.scanning = False
        self.status_var.set("正在停止...")
    
    def _scan_network(self):
        """扫描网络"""
        try:
            local_ip = self.local_ip_var.get()
            subnet_mask = self.subnet_mask_var.get()
            
            _, host_ips = self.network_utils.calculate_network(local_ip, subnet_mask)
            
            thread_count = int(self.thread_count_var.get())
            total_ips = len(host_ips)
            scanned = 0
            alive_count = 0
            
            self.status_var.set(f"正在扫描 {total_ips} 个IP地址...")
            
            with ThreadPoolExecutor(max_workers=thread_count) as executor:
                future_to_ip = {executor.submit(self.network_utils.ping_ip, ip): ip for ip in host_ips}
                
                for future in as_completed(future_to_ip):
                    if not self.scanning:
                        break
                    
                    try:
                        ip, is_alive, delay = future.result(timeout=5)
                        scanned += 1
                        
                        progress = (scanned / total_ips) * 100
                        self.progress_var.set(progress)
                        self.status_var.set(f"已扫描 {scanned}/{total_ips}")
                        
                        if is_alive:
                            mac = self.network_utils.get_mac_address(ip)
                            self.root.after(0, lambda i=ip, m=mac, d=delay: self._add_result(i, m, d))
                            alive_count += 1
                            
                    except Exception:
                        pass
            
            self.scanning = False
            self.scan_button.config(state=tk.NORMAL)
            self.stop_button.config(state=tk.DISABLED)
            
            if self.scanning:
                self.status_var.set(f"扫描完成! 发现 {alive_count} 台在线主机")
            else:
                self.status_var.set("扫描已停止")
            
            self.result_count_var.set(f"扫描结果: {alive_count} 台主机在线")
            
        except Exception as e:
            self.root.after(0, lambda: messagebox.showerror("错误", f"扫描过程中发生错误: {str(e)}"))
            self.scanning = False
            self.scan_button.config(state=tk.NORMAL)
            self.stop_button.config(state=tk.DISABLED)
            self.status_var.set("扫描出错")
    
    def _add_result(self, ip: str, mac: str, delay: float):
        """添加扫描结果到列表"""
        self.result_tree.insert("", tk.END, values=(ip, mac, f"{delay:.1f}", "在线"))
    
    def _clear_results(self):
        """清空结果列表"""
        for item in self.result_tree.get_children():
            self.result_tree.delete(item)
        self.result_count_var.set("扫描结果: 0 台主机在线")
        self.progress_var.set(0)
    
    def _get_default_save_path(self):
        """获取默认保存路径（用户文档目录）"""
        try:
            if 'USERPROFILE' in os.environ:
                documents_path = os.path.join(os.environ['USERPROFILE'], 'Documents')
                if os.path.exists(documents_path):
                    return documents_path
            
            if 'HOME' in os.environ:
                documents_path = os.path.join(os.environ['HOME'], 'Documents')
                if os.path.exists(documents_path):
                    return documents_path
            
            return os.path.expanduser('~')
        except Exception:
            return os.path.expanduser('~')
    
    def _export_results(self):
        """导出扫描结果"""
        items = self.result_tree.get_children()
        if not items:
            messagebox.showwarning("警告", "没有可导出的结果")
            return
        
        try:
            from tkinter import filedialog
            
            default_path = self._get_default_save_path()
            
            filename = filedialog.asksaveasfilename(
                defaultextension=".txt",
                filetypes=[("文本文件", "*.txt"), ("所有文件", "*.*")],
                initialfile=f"scan_results_{time.strftime('%Y%m%d_%H%M%S')}.txt",
                initialdir=default_path,
                title="保存扫描结果"
            )
            
            if not filename:
                return
            
            try:
                with open(filename, 'w', encoding='utf-8') as f:
                    f.write("局域网扫描结果\n")
                    f.write("=" * 50 + "\n")
                    f.write(f"扫描时间: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"本机IP: {self.local_ip_var.get()}\n")
                    f.write(f"子网掩码: {self.subnet_mask_var.get()}\n")
                    f.write("=" * 50 + "\n\n")
                    f.write(f"{'IP地址':<20} {'MAC地址':<20} {'响应延迟(ms)':<15}\n")
                    f.write("-" * 55 + "\n")
                    
                    for item in items:
                        values = self.result_tree.item(item, 'values')
                        f.write(f"{values[0]:<20} {values[1]:<20} {values[2]:<15}\n")
                
                messagebox.showinfo("成功", f"结果已成功导出到:\n{filename}")
                
            except PermissionError:
                messagebox.showerror(
                    "权限错误", 
                    f"无法保存到该位置，可能需要管理员权限。\n\n"
                    f"建议保存到以下位置：\n"
                    f"• 桌面\n"
                    f"• 文档文件夹\n"
                    f"• 用户主目录\n\n"
                    f"当前尝试的路径: {filename}"
                )
            except IsADirectoryError:
                messagebox.showerror("错误", "选择的路径是一个目录，请选择一个文件名。")
            except OSError as e:
                messagebox.showerror("系统错误", f"保存文件时发生系统错误:\n{str(e)}")
            except UnicodeEncodeError:
                messagebox.showerror("编码错误", "文件编码失败，请尝试使用其他文件名。")
            except Exception as e:
                messagebox.showerror("导出失败", f"保存文件时发生未知错误:\n{str(e)}")
        
        except Exception as e:
            messagebox.showerror("错误", f"导出过程中发生错误: {str(e)}")


def main():
    """主函数"""
    root = tk.Tk()
    
    try:
        root.tk.call('tk', 'scaling', 1.0)
    except:
        pass
    
    app = PCScanApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
