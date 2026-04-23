import { Prism as SyntaxHighlighter } from 'react-syntax-highlighter'
import { oneDark } from 'react-syntax-highlighter/dist/esm/styles/prism'

interface CodeSnippetProps {
  code: string
  language: string
  highlightLine?: number
}

export const CodeSnippet = ({ code, language, highlightLine }: CodeSnippetProps): JSX.Element => {
  return (
    <SyntaxHighlighter
      language={language}
      style={oneDark}
      customStyle={{ margin: 0, borderRadius: '0.5rem', border: '1px solid #30363D' }}
      wrapLongLines
      showLineNumbers
      lineProps={(lineNumber) =>
        lineNumber === highlightLine
          ? { style: { backgroundColor: 'rgba(255, 68, 68, 0.25)', display: 'block' } }
          : { style: { display: 'block' } }
      }
    >
      {code}
    </SyntaxHighlighter>
  )
}
