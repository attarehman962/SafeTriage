import Link from "next/link";

export default function NotFound() {
  return (
    <div className="panel empty">
      <h1>Not found</h1>
      <p>
        That page does not exist. <Link href="/">Back to the dashboard</Link>
      </p>
    </div>
  );
}
