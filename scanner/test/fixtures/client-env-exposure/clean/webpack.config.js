const webpack = require('webpack');

const allowed = ['NODE_ENV', 'PUBLIC_API_URL'];
const publicEnv = Object.fromEntries(allowed.map((name) => [name, process.env[name]]));

module.exports = {
  entry: './src/index.js',
  mode: process.env.NODE_ENV,
  plugins: [
    new webpack.EnvironmentPlugin(['NODE_ENV', 'PUBLIC_API_URL']),
    new webpack.EnvironmentPlugin(publicEnv),
    new webpack.DefinePlugin({
      'process.env.PUBLIC_API_URL': JSON.stringify(process.env.PUBLIC_API_URL),
      'process.env': JSON.stringify(publicEnv),
    }),
  ],
};
