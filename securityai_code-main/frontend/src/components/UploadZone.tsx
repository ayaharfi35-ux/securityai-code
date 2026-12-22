import React, { useRef, useState } from "react";
import { Upload, FileCode2, X } from "lucide-react";

interface UploadZoneProps {
  selectedFile: File | null;
  onFileSelect: (file: File | null) => void;
  disabled?: boolean;
}

export const UploadZone: React.FC<UploadZoneProps> = ({ selectedFile, onFileSelect, disabled }) => {
  const inputRef = useRef<HTMLInputElement>(null);
  const [dragging, setDragging] = useState(false);

  const handleFiles = (files: FileList | null) => {
    if (files && files.length > 0) {
      onFileSelect(files[0]);
    }
  };

  return (
    <div
      onDragOver={(e) => {
        e.preventDefault();
        if (!disabled) setDragging(true);
      }}
      onDragLeave={() => setDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setDragging(false);
        if (!disabled) handleFiles(e.dataTransfer.files);
      }}
      onClick={() => !disabled && inputRef.current?.click()}
      className={`cursor-pointer rounded-lg border border-dashed p-6 text-center transition-colors ${
        dragging
          ? "border-blue-500 bg-blue-500/5"
          : "border-[#2A354B] bg-[#0B0F1A] hover:border-slate-500 hover:bg-[#0E1422]"
      } ${disabled ? "opacity-60 pointer-events-none" : ""}`}
    >
      <input
        ref={inputRef}
        type="file"
        accept=".zip,.py,.js,.jsx,.ts,.tsx,.java,.php,.go,.rb,.cs,.c,.cpp,.rs,.sql,.json,.txt,.toml,.xml,.yml,.yaml"
        className="hidden"
        onChange={(e) => handleFiles(e.target.files)}
      />

      {selectedFile ? (
        <div className="flex items-center justify-center gap-3">
          <FileCode2 className="h-6 w-6 text-blue-400" />
          <div className="text-left">
            <p className="text-xs font-semibold text-slate-100">{selectedFile.name}</p>
            <p className="text-[11px] text-slate-400 font-mono">{(selectedFile.size / 1024).toFixed(1)} KB</p>
          </div>
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onFileSelect(null);
            }}
            className="ml-2 rounded p-1 text-slate-400 hover:bg-[#192133] hover:text-white"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
      ) : (
        <>
          <Upload className="mx-auto h-6 w-6 text-slate-400 mb-2" />
          <p className="text-xs font-medium text-slate-200">
            Drop a <span className="font-mono text-blue-400">.zip</span> archive or source file here, or{" "}
            <span className="text-blue-400 underline underline-offset-2">browse</span>
          </p>
          <p className="mt-1 text-[11px] text-slate-500">
            Python, Java, JS/TS, PHP, Go, and manifests (requirements.txt, package.json, pom.xml)
          </p>
        </>
      )}
    </div>
  );
};
