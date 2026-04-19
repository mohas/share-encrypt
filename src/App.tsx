import FileEncryptUploader from "./FileEncryptUploader";
import "./index.css";

import reactLogo from "./react.svg";

export function App() {
  return (
    <div className="max-w-7xl mx-auto p-8 relative z-10">
      <div className="flex justify-center items-center gap-8 mb-8">
        <img
          src={reactLogo}
          alt="React Logo"
          className="h-24 p-6 transition-all duration-300 hover:drop-shadow-[0_0_2em_#61dafbaa] animate-[spin_20s_linear_infinite]"
        />
      </div>

      <FileEncryptUploader />
    </div>
  );
}

export default App;
